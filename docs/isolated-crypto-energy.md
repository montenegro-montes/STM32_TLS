# Isolated cryptography energy study for the STM32 TLS client

## Status and scope

This is a **separate experiment** from the TLS campaign. A dedicated UART-controlled benchmark firmware mode (`LAB_RUN_TLS13=15`), public signature vectors, V3PWR capture runner, and summary helper are implemented. The default TLS campaign remains mode 14. An isolated mode-15 ELF was built successfully, but this workflow has not verified that it is flashed or validated on the board; no isolated primitive energy values are claimed yet. The capture runner labels all integrated values `PROVISIONAL` because PF13-trigger alignment has not been independently calibrated for this mode.

Measure the actual wolfCrypt calls executed on the STM32 **client**, under the same clock, supply, wolfSSL configuration, and compiler settings as the article's TLS client. Server-only operations, such as ML-KEM encapsulation and signature generation, are outside this STM32 energy study. A host benchmark would measure a different processor and cannot replace board energy.

## Primitive inventory

Use the compiled experiment's call trace and signature-profile manifest to confirm which rows apply to a given campaign. The core client matrix is:

| Family | Isolated calls and variants | Boundary |
|---|---|---|
| Key exchange | X25519 key generation and shared secret; ML-KEM-768 key generation and decapsulation | Match the hybrid group and `wc_*` calls used by the client. Generate valid key/ciphertext inputs outside the measured decapsulation window. |
| Authentication | ECDSA P-256/SHA-256, P-384/SHA-384, P-521/SHA-512 verification; ML-DSA-44/65/87 verification; SLH-DSA SHA2 and SHAKE 128s/192s/256s verification | Use a valid public key, message or digest, and signature for each configured profile. Include only variants actually used in the article's TLS runs. Key import and signature decoding are separate from the verify call. |
| TLS symmetric work | AES-128-GCM encrypt and decrypt; SHA-256/384/512; SHAKE256 with 16/24/32-byte output; HMAC-SHA-256; HKDF extract/expand | Fix input sizes to representative observed TLS record and transcript sizes. Record size, key size, nonce and AAD in each row. |
| Credential-specific work | MTC Merkle SHA-256 parts and any signature verification calls in cofirm/authority checks | Report composed proof or credential routines separately from raw SHA/signature primitives. Do not add nested results together. |

SHA-3/SHAKE functions inside ML-KEM and SLH-DSA are internal work of those APIs. Standalone SHA-3/SHAKE tests may explain implementation costs but are not extra additive components of ML-KEM or SLH-DSA. Likewise, certificate parsing, CertificateVerify processing, `ProcessReply`, UART callbacks, and whole HKDF/TLS helpers are composed operations, not primitive crypto calls. They can form a second, separately labeled benchmark tier.

## Measurement design

1. Build a **dedicated benchmark firmware** from the same pinned source/configuration. Keep the compiled TLS campaign firmware and its hash unchanged. Save the benchmark ELF hash and the exact wolfSSL source revision.
2. Provision valid, public test vectors for each verify/decapsulate API. Prepare or import keys and input buffers before the measured burst. Verify every call result; reject the burst if any call fails. For key generation, include RNG consumption because the TLS call includes it; label a deterministic-seed variant separately if studied.
3. Record at least 100 successful invocations per primitive and variant. Start with 10 independent measured bursts of 10 calls. Increase burst size for very short primitives until each measured interval has sufficient current samples; retain at least 10 independent bursts and report the actual total call count. For long SLH-DSA operations, keep bounded batches and check meter thermal limits.
4. In every burst, record one active interval and a paired idle/control interval under the same supply and clock state. Keep UART output, fixture generation, key import, and cleanup outside the intervals. Record DWT cycles for duration and align the interval boundaries to the *same* STLINK-V3PWR `current.csv` used for energy integration. Do not convert cycles or mean power alone into energy.
5. Use the configured voltage reference only as an explicit constant-voltage approximation. Retain raw meter samples, synchronization and calibration provenance, missing-sample/gap flags, firmware hash, call count, success count, input size, and operation parameters. Reject intervals that cannot be synchronized or resolved at the sample rate; do not turn missing energy into zero.
6. Randomize or rotate primitive order between independent runs and keep the supply/board thermal condition documented. Include warmups outside measured intervals. An idle/control interval estimates the MCU's background power; it is not a cryptographic primitive.

The primary number is **gross measured MCU energy per successful call**: total active-burst energy divided by successful calls. A secondary idle-adjusted value is `(E_active - P_idle × T_active) / calls`, using the paired control's measured `P_idle = E_idle / T_idle`. Preserve negative adjusted values if noise produces them; never clamp them to zero. The sample SD is calculated across independent burst means, not claimed as the variance of 100 independent sessions. The isolated results cannot be summed to reproduce TLS handshake energy: real TLS adds parsing, memory, control flow, I/O and nesting, and uses different input contexts.

## Result CSV for the prepared summary helper

After electrical integration and validity checks, write one row per active or paired idle interval:

```text
run_id,firmware_sha256,primitive,variant,batch_id,phase,calls,energy_j,duration_s,status
```

`phase` is `active` or `idle`; idle rows have `calls=0`. `energy_j` is the measured, integrated MCU energy for that interval. A valid active row has all requested calls completed successfully. The current capture runner writes `status=PROVISIONAL` until MCU-to-meter alignment is independently validated; the summary helper requires an explicit opt-in for these exploratory values. Use identical `run_id`, firmware, primitive, variant and batch ID to pair active and idle rows. Keep additional provenance columns in the source CSV or a companion manifest; the summary script does not replace their validation.

With at least 10 bursts and 100 successful calls per variant:

```bash
cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
./bin/stm32-crypto-bench summary \
  artifacts/crypto-isolated/full-01/batches.csv \
  --output-dir artifacts/crypto-isolated/full-01/summary \
  --accept-provisional
```

The helper writes `primitive_summary.csv`, `primitive_batches.csv` and `primitive_summary.json`. Its default gates require 10 bursts and 100 successful calls per variant. A missing paired idle control yields a blank adjusted result, not zero. The helper reports gross and idle-adjusted means in mJ per call, sample SD across bursts, and mean duration in ms per call.


## Run on the STM32

The benchmark ELF has already been built at `artifacts/crypto-isolated/firmware-build-01/Release/wolfSSL_TLS13.elf` (SHA-256 `206974604f741c12be729d6d22c46d7584f2f7840e3e34bbebb026ab84b37911`). To regenerate vectors or build after source changes, use a new build-output directory:

```bash
cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
python3 host/prepare_crypto_bench_vectors.py \
  --bundle artifacts/signature-fixtures \
  --output firmware/wolfSSL_TLS13/mtc_core/crypto_bench_vectors.h
python3 host/build_firmware.py \
  --output artifacts/crypto-isolated/firmware-build-02 \
  --lab-mode 15 --instrumentation on
```

The vector generator uses only public keys, messages, and signatures; it validates the signatures before writing the C header. The output directory must not exist before a build. Flash the existing `firmware-build-01` ELF with STM32CubeIDE or STM32CubeProgrammer; building does not flash the MCU. The installed CubeProgrammer CLI accepts ELF files, for example:

```bash
/Applications/STM32CubeIDE.app/Contents/Eclipse/plugins/com.st.stm32cube.ide.mcu.externaltools.cubeprogrammer.macosaarch64_1.0.100.202603051304/tools/bin/STM32_Programmer_CLI \
  -c port=SWD \
  -w artifacts/crypto-isolated/firmware-build-01/Release/wolfSSL_TLS13.elf \
  -v -rst
```

Restore the known mode-14 TLS ELF before the TLS campaign.

Connect the STM32 UART to the host at 115200 baud, PF13 to the STLINK-V3PWR TGI input, the grounds together, and V3PWR VOUT to the board supply as in the existing energy setup. The runner identifies the STM32 UART and V3PWR PWR port from USB identity and uses the existing mode-15 ELF automatically. After flashing and resetting the board, you can check the benchmark UART without opening the meter or requiring a local ELF **if the STM32 is already powered**. This probe does not turn on V3PWR VOUT. The selected `--elf` path is only a local reference and does not prove which image is flashed:

```bash
./bin/stm32-crypto-bench --probe-only
```

Then run a small operation:

```bash
./bin/stm32-crypto-bench --operation-id 6 --run-id sha256-check-2 --allow-power-on
```

Use a fresh `--run-id` for each attempt; the runner preserves failed attempt directories and UART evidence. If `--probe-only` does not receive `READY,crypto-bench-v1`, check board power/V3PWR VOUT, the flashed mode-15 ELF, and the selected UART. The measurement command prepares V3PWR supply before its own UART probe. The runner sends several `PING` probes before reporting failure.

If several matching devices are connected or USB roles cannot be resolved, the runner stops and asks for `--uart-port` and/or `--meter-port`; use `--elf` only when you flashed a different mode-15 build. `--allow-power-on` authorizes the runner to switch V3PWR VOUT on when needed. It does not flash the MCU. Once the first capture is valid, run `./bin/stm32-crypto-bench --run-id full-01 --allow-power-on`; the launcher selects `--all` by default and runs all 23 operation IDs. Each ID produces ten paired idle/active batches. The runner saves raw current data, UART transcript, capture metadata, window timing, and a combined `batches.csv` under `artifacts/crypto-isolated/full-01/`. The first operation performs the full 180-second settling and stability check. Later operations reuse the recently stable reference only when the same meter, voltage, sample rate, capture integrity and current temperature pass bounded checks; each operation still runs the V3PWR `calib` command. If a check fails, full conditioning runs again. `--timeout` raises the per-operation UART wait if necessary.

If a full run was launched with an older runner that repeats the 180-second
wait, stop it with Ctrl+C and wait for the shell prompt. Resume only after the
old process exits:

```bash
./bin/stm32-crypto-bench --resume --run-id full-01 --allow-power-on
```

The runner validates saved complete operations and retains their CSV rows. It
archives a closed but incomplete current attempt under `full-01/interrupted/`
before retrying that operation; it refuses to resume while the current attempt
has no closed `capture.json`. If the prior stable temperature evidence is too
old or outside the reuse limits, the first resumed operation conditions the
meter normally. Do not run two benchmark processes against the meter at once.

Summarize an exploratory run explicitly:

```bash
./bin/stm32-crypto-bench summary \
  artifacts/crypto-isolated/full-01/batches.csv \
  --output-dir artifacts/crypto-isolated/full-01/summary \
  --accept-provisional
```

The summary includes `alignment_status=PROVISIONAL`. Do not use these numbers as calibrated article results. Before publication, establish and document MCU-to-meter edge alignment and uncertainty on this benchmark firmware, verify the flashed ELF identity, and rerun or reprocess from the retained raw captures. A successful build and host-only tests do not establish electrical validity or that every primitive succeeds on the target.

### Operation IDs

| IDs | Operation | Calls per batch |
|---|---|---:|
| 0–1 | X25519 key generation; shared secret | 10 |
| 2–3 | ML-KEM-768 key generation; decapsulation | 10 |
| 4–10 | AES-128-GCM encrypt/decrypt, SHA-256/384/512, HMAC-SHA-256, HKDF-SHA-256 | 1000 |
| 11–13 | ECDSA P-256/P-384/P-521 verify | 10 |
| 14–16 | ML-DSA-44/65/87 verify | 10 |
| 17–22 | SLH-DSA SHA2-128s/192s/256s and SHAKE-128s/192s/256s verify | 10 |
| 23–25 | SHAKE256, 512-byte input and 16/24/32-byte output | 1000 |
| 26–28 | `wc_ecc_check_key` on imported P-256/P-384/P-521 public keys | 10 |
| 29–31 | X9.63 EC public-key import plus `wc_ecc_check_key`, P-256/P-384/P-521 | 10 |

All IDs run 5 unmeasured warmups and 10 measured batches. The fixture setup and UART output are outside each active interval. For the short primitives, 1000 calls form a resolvable burst; for the long primitives, 10 calls per batch give at least 100 calls overall. With a SHAKE-capable mode-15 ELF, `--all` runs IDs 0–25; the legacy `firmware-build-01` ELF retains IDs 0–22. The new EC-check mode-15 ELF runs IDs 0–31. The runner checks the selected ELF and board READY operation count before acquisition, so a mismatched flash is rejected. Use `--shake-only` for IDs 23–25, `--ecc-key-check-only` for IDs 26–28, and `--ecc-import-check-only` for IDs 29–31.

### EC public-key check measurements

IDs 26–28 measure `wc_ecc_check_key` on a decoded public key; key decoding and RNG setup occur before the capture window. IDs 29–31 measure a repeated MTC-like sequence: initialize the RNG and ECC key, import the uncompressed X9.63 point, assign the RNG, call `wc_ecc_check_key`, then free both objects. The raw point is prepared from the existing P-256/P-384/P-521 benchmark public-key fixtures outside acquisition. This includes the wolfCrypt point-import validation and the explicit `wc_ecc_check_key` call; it does not include SPKI DER parsing, signature verification, or the surrounding MTC authority logic. Each operation runs 5 warmups and 100 measured calls (10 calls in each of 10 active windows).

Build a fresh mode-15 ELF and flash it once before collecting these measurements. Use the targeted command for only the composite import/check measurements:

```bash
./bin/stm32-crypto-bench --ecc-import-check-only \
  --elf artifacts/crypto-isolated/firmware-build-ecc-check-01/Release/wolfSSL_TLS13.elf \
  --run-id ecc-import-check-01 --allow-power-on
```

Use `--ecc-key-check-only` to measure the check call separately, or `--all` to capture all 32 operations with the same ELF. The ELF path selects a local build; it does not flash the board.

### SHAKE comparison for SLH-DSA

The SLH-DSA-SHAKE variants use SHAKE256 at all three security levels. SLH-DSA-SHA2 verification uses SHA-256 at level 128 and SHA-256 plus SHA-512 at levels 192 and 256; SHA-384 is not the SLH-DSA-SHA2 level-192 hash. The added benchmark records SHAKE256 on a 512-byte input with 16, 24, or 32 output bytes. It performs init, update, and final per call, matching the existing whole-call SHA-2 benchmark boundary. The SLH-DSA implementation also hashes short address-prefixed inputs, reuses precomputed states, and performs many hash invocations. Thus these one-shot results characterize the hash API and cannot be multiplied or subtracted to attribute the SHA2-versus-SHAKE verification difference.

After building a fresh mode-15 ELF and flashing it, run `./bin/stm32-crypto-bench --all --elf artifacts/crypto-isolated/firmware-build-shake-01/Release/wolfSSL_TLS13.elf --run-id full-shake-01 --allow-power-on` to collect all 26 operations in one firmware-identical run. To capture only the new operations:

```bash
./bin/stm32-crypto-bench --shake-only \
  --elf artifacts/crypto-isolated/firmware-build-shake-01/Release/wolfSSL_TLS13.elf \
  --run-id shake-01 --allow-power-on
./bin/stm32-crypto-bench summary artifacts/crypto-isolated/shake-01/batches.csv \
  --output-dir artifacts/crypto-isolated/shake-01/summary --accept-provisional
./bin/stm32-crypto-bench sensitivity artifacts/crypto-isolated/shake-01 \
  --output-dir artifacts/crypto-isolated/shake-01/alignment-sensitivity
```

Use a fresh build directory, for example `python3 host/build_firmware.py --output artifacts/crypto-isolated/firmware-build-shake-01 --lab-mode 15 --instrumentation on`. The `--elf` path does not flash the board. The new run cannot be merged with `full-01` as one firmware-identical experiment because it uses a different ELF; retain separate run IDs and hashes.

## Alignment sensitivity without external timing equipment

The `sensitivity` subcommand reintegrates the retained raw current CSV under
explicitly hypothetical offset and clock-drift mappings. It checks the saved
SHA-256 of the raw CSV, hardware trigger, sample continuity and UART windows.
For the saved SHA-256 check:

```bash
./bin/stm32-crypto-bench sensitivity \
  artifacts/crypto-isolated/sha256-check-3/op-06 \
  --output-dir artifacts/crypto-isolated/sha256-check-3/alignment-sensitivity-02
```

For a completed full run, analyze every operation in one call after generating
`batches.csv`:

```bash
./bin/stm32-crypto-bench sensitivity \
  artifacts/crypto-isolated/full-01 \
  --output-dir artifacts/crypto-isolated/full-01/alignment-sensitivity
```

The combined report includes `alignment_sensitivity.csv/json` and
`sensitivity_overview.csv`, with one row per operation and the minimum, maximum
and largest deviation within the chosen hypothetical grid.

The default offset scenarios are -1, -0.05, 0, +0.05 and +1 ms, with zero
hypothetical drift. Use `--offset-ms` and `--drift-ppm` to explore other
comma-separated scenarios. The output is `alignment_sensitivity.csv/json`; choose a fresh output directory for each reanalysis.
These values are **not confidence intervals or calibration limits**: without an
independent physical timing reference, we do not know that the true offset or
drift lies in any chosen grid. This check quantifies sensitivity and leaves the
original `PROVISIONAL` status unchanged. The existing mode-14 CPU-load fit is
also provisional and cannot certify this mode-15 benchmark.

## Article comparison

Present the isolated primitive results before the full TLS energy breakdown, with separate rows for algorithm variant and input size. Compare ranking and scale, not direct additivity. For example, ML-KEM key generation and decapsulation, X25519 work, signature verification, and AES/HKDF can be compared within the same STM32 board configuration. Then show the measured TLS windows and explain where certificate processing, protocol work and transport alter the total. State that isolated bursts are repeated calls on prepared inputs, whereas TLS data come from full connections.
