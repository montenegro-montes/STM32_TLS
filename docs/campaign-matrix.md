# Restartable campaign matrix

`stm32-campaign-matrix` runs the existing `stm32-measure` launcher for
36 signature/credential configurations. The credential modes are X.509,
MTC standalone and MTC landmark; all use X25519MLKEM768. The nine
post-quantum X.509 configurations are already included in these 36 campaigns.
VOUT/device prompts retain terminal stdin.
No firmware reset is requested by the matrix.

Prepare all signature/depth fixtures and build/flash their matching ELF first.
The matrix requires an existing bundle; it never builds or flashes firmware.

```sh
./bin/stm32-campaign-matrix --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf --warmups 5 --handshakes 30
```

For TLS timing with the board only, start a separate checkpoint with
`--new-matrix --no-meter --baud 115200` and the ELF and fixture bundle used by
the flashed firmware. This mode requires all warmup and measured handshakes to
succeed and records current capture as `not_requested`; it does not produce
energy measurements. Resume with the same options and `--resume-state` instead
of `--new-matrix`. The checkpoint pins the measurement mode and baud.

Press Ctrl+C once when leaving. The wrapper forwards SIGINT to the owned
campaign process group and waits for the existing runner's bridge/container
cleanup. Progress is saved atomically in `artifacts/matrix/matrix-*.json`.
The matrix lock prevents concurrent matrix launchers. Do not close the terminal
or kill processes during cleanup. Forced shutdown is recorded and blocks
automatic recovery until orphan resources have been inspected.

Run the SAME command again. One unfinished checkpoint is detected automatically.
Completed campaigns are checked and skipped. The interrupted combination is
restarted from its first warmup, not from a missing individual handshake.
Its measurement directory, PCAP directory and exact attempt-result directories
are listed; type `RESUME` to delete only those incomplete campaign outputs.
Other campaigns, calibration, credentials, builds and the checkpoint remain.
Deletion/retry history retains the discarded campaign ID; the replacement
receives a fresh ID. There are no silent handshake replacement retries.

Recovery requires identical ELF SHA-256, credential/public-header/chain files,
relevant source files, Docker image identity and forwarded options. The ELF
hash identifies the file, not proof of the bytes currently flashed. The existing
runner still checks the board protocol, credential material and meter/calibration
compatibility. Use the same board and power wiring; changed hardware is not
established by file hashes. Automatic calibration selection remains the runner's
existing policy; it is recorded separately by each campaign.

A genuine failed campaign stops the matrix and preserves its evidence. It is
not automatically retried on the next launch. To explicitly discard/retry it:

```sh
./bin/stm32-campaign-matrix --retry-failed --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf --warmups 5 --handshakes 30
```

If several checkpoints are unfinished, select one:

```sh
./bin/stm32-campaign-matrix --resume-state artifacts/matrix/matrix-ID.json --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf --warmups 5 --handshakes 30
```

`--new-matrix` starts separately and preserves previous output. It is required
when inputs change; old and new results are not combined. After clearing campaign
data with menu `c`, an old matrix cannot resume completed rows whose evidence
was removed; start a new matrix. Menu `x` also removes checkpoints.

`--dry-run` prints planned commands only: no checkpoint writes, Docker checks,
UART access, acquisition, deletion, firmware build or campaign execution.
This implementation has not been executed or hardware-validated by this change.

Manual acceptance sequence: start with `--warmups 0 --handshakes 2`, interrupt
partway through a later combination, and repeat the identical command. Confirm
completed campaign hashes remain unchanged and only the interrupted directories
are listed for deletion. Repeat with nonzero warmups. Verify changing the ELF,
image, credentials or options refuses recovery before deletion; cancellation at
`RESUME` must leave all evidence intact. A genuine TLS error must stop and remain
failed until `--retry-failed` is explicitly selected. No debugger/reset is needed.


## Historical recovery policy

The historical import procedure below describes older checkpoints. The current
36-campaign plan uses only its own checkpoint when resuming and does not import
earlier measurements.

On restart, the runner also looks for unique compatible complete campaigns
outside its journal. It offers an `IMPORT` preview before marking them complete;
no campaign data is deleted during import. It checks the saved ELF bytes,
image ID, fixture manifest hashes, measured-source hashes, requested attempt
counts, all successful attempt results and captured PCAP hashes/audits/keylogs.
Ambiguous or unverifiable candidates remain unclaimed. Historical import is
restricted to the original default settings (no forwarded overrides, D=3,
30-second target timeout, automatic 20 kHz capture); other configurations need
an existing checkpoint. Incomplete historical campaigns are not silently
claimed or deleted. Missing combinations remain pending and must run.

Checkpoint comparison ignores changes to the matrix orchestrator and tests,
which are outside the TLS measurement path. Firmware, measurement code,
credentials, image and settings remain strictly checked. This permits runner
recovery fixes without forcing a new experimental matrix.


Historical import v4 requires both complete TLS results and a complete,
loss-free automatic current acquisition: power status complete, acquisition
started, end marker and summary received, zero missing samples, at least two
samples and no acquisition error. Partial/incomplete power is never imported
or counted as a finished measurement campaign. Existing checkpoint rows that
were accepted under the earlier TLS-only policy are requeued with fresh IDs;
their original output is retained and its exclusion is recorded in the journal.
To recheck a checkpoint already marked fully complete, select it explicitly
with `--resume-state`; automatic discovery normally selects unfinished matrices.

The source filter excludes only host tests and the orchestrator; firmware
client/test sources remain checked. Restoring omitted firmware-test pins in
an older checkpoint requires an identical compiled ELF and all previous
retained pins unchanged; that metadata migration is journaled.


Partial/incomplete current captures are removed before repeating the combination.
The preview requires `RESUME` and is restricted to the verified campaign's
measurement, PCAP and exact per-attempt result directories. Calibration,
fixtures and complete measurement campaigns are not deletion targets. The
checkpoint records cleanup intent and completion so cancellation/interruption
cannot silently mark the combination finished. Earlier preserve-only exclusions
are also queued for this confirmed cleanup on restart. No cleanup runs merely
by installing this code change.


V3PWR warm-up and calibration before capture are described in
[v3pwr-conditioning.md](v3pwr-conditioning.md). Each matrix invocation settles
the first pending campaign and calibrates before every acquisition; the
remaining campaigns skip repeated settling waits after the first success.


## Ctrl+C shutdown

Ctrl+C requests an orderly shutdown: the active stm32-measure child receives
SIGINT, finalizes acquisition/evidence and closes owned bridge/server resources,
then verifies VOUT OFF through a fresh exclusive PWR session. The matrix waits
up to 180 seconds for this cleanup and retains its checkpoint. Additional
interrupts during cleanup are ignored. SIGTERM requests the same graceful path;
forced process/USB termination cannot guarantee finalization or power-off.

Between child runs, Ctrl+C also requests VOUT OFF using the recorded meter port
and identity. Unknown/disconnected/busy or changed instruments are never scanned
or switched blindly: the program reports OFF NOT CONFIRMED. No-meter/external
modes do not control an instrument. AUX and voltage settings are untouched.
VOUT OFF removes target supply; it does not shut down the USB-powered meter.
Shutdown-control evidence is saved under artifacts/power-control/interrupt-off-*.
The child and matrix may both verify OFF; the second operation is idempotent.
These paths were prepared but not executed on hardware in this change.


When several matrices are unfinished, launch without options to see a numbered
selector (newest first), completed/total counts, next combination and a code-
change warning. Choose a number to request strict resume, `n` for a separate
matrix using current code or `q` to cancel. This does not delete old checkpoints.
A pin mismatch lists changed fields/files and refuses resume; selection alone
never authorizes mixing different measurement implementations.


Before automatic checkpoint selection, the matrix removes empty schema-1
journals only if none of their current/historical campaign IDs has any saved
entry under measurement/, pcap/ or results/. Cleanup holds matrix.lock and
prints each removed JSON; only checkpoint files are unlinked. Unknown/corrupt
journals, symlinks and any checkpoint with associated output are retained.
An explicit --resume-state is never automatically removed by this scan.
No cleanup occurs in --dry-run or merely by installing this change.
