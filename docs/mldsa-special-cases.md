# ML-DSA special-case energy experiments

Scope: ML-DSA-44, ML-DSA-65, and ML-DSA-87 with X25519MLKEM768. Preserve the
completed 36-campaign baseline and its fixture bundle. Separate the energy of
preparation, key-share preparation A, TLS connection, and application transfer.
Do not combine overlapping inclusive windows.

| Case | Observable path | Current state |
|---|---|---|
| A0 | Valid retained Landmark; one authenticated connection | Baseline scenario 13 |
| A4 | Direct Standalone: one authenticated connection without local Landmark selection | Baseline scenario 12 |
| A1.1 | Client imports an expired local Landmark, receives `MTC_LANDMARK_ERR_DATE`, then selects Standalone before ClientHello | Scenario 17, mode 19; new firmware and live validation pending |
| A1.2 | Client imports a locally corrupted MTS1, receives `MTC_LANDMARK_ERR_PIN`, then selects Standalone before ClientHello | Scenario 18, mode 20; new firmware and live validation pending |
| A2 | Client has a valid retained Landmark, but the presented valid certificate belongs to a different subtree; Standalone is independently admissible | Scenario 16, mode 18; previously measured |
| A3 | First Landmark selection rejected at EncryptedExtensions; one fresh Standalone connection | Scenario 15, mode 17; previously measured |

A1.1 and A1.2 replace the former configured-absence A1 in the active study.
That older scenario 14 and its completed nine-campaign matrix remain historical
evidence, not part of the new matrix. The local-state check occurs after the
trusted CA is authenticated and before the first ClientHello. For A1.1 the
laboratory makes a local copy of the provision with its validity ending before
the current authenticated clock time. For A1.2 it flips one byte in a local
MTS1 copy, preserving its format but breaking the independently pinned SHA-256.
Neither mutation changes the saved fixture or the server credential. The
firmware proceeds to Standalone only when the local import returns the exact
expected error; any other result stops the run. The version-2 UART report
records the local import error and the trace records the import window.

The `--mldsa-special-only` matrix now selects A1.1, A1.2, A2, and A3 for
ML-DSA-44/65/87 (12 campaigns). Start it with `--new-matrix`; the completed
earlier matrix is preserved. The default 36-campaign plan is unchanged. The
A1.1/A1.2 paths have since been measured in the separate ML-DSA matrix.

## One firmware for the complete study

Use `--full-and-special` for 48 campaigns: the 36 baseline configurations
followed by A1.1, A1.2, A3, and A2 at each of the three ML-DSA levels. All
48 slots pin one credential bundle, Docker image, and mode-14 ELF. The bundle
must contain all 12 signature profiles and the two-leaf A2 fixtures for the
three ML-DSA profiles. An ordinary `all` bundle lacks the A2 fixtures; an
`ml-dsa-a2` bundle lacks the other nine profiles.

Run these preparation commands yourself from the STM32_TLS directory. They
create a new isolated bundle and build directory; earlier evidence remains
in place. Record the bundle path printed as `Credentials ready` and use it
for every subsequent command:

```bash
./bin/stm32-measure --prepare-signatures all-a2 \
  --image sha256:f8441b826ca05305636370d2cf84975d2104c88d4fa14b79c4debfb01fb914c2
```

Read the newly prepared bundle path from its saved pointer, then build a
fresh ELF. Choose another output name if this directory already exists:

```bash
bundle_dir="$(python3 -B -c 'import json; print(json.load(open("artifacts/signature-provisioning.json"))["bundle"])')"
python3 host/build_firmware.py \
  --output artifacts/signature-build-all-a2-01 \
  --signature-fixtures "$bundle_dir" \
  --lab-mode 14 --instrumentation on
```

Flash and verify the ELF once, then reset the board. The `--elf` option
selects an existing local file; it does not flash the STM32:

```bash
/Applications/STM32CubeIDE.app/Contents/Eclipse/plugins/com.st.stm32cube.ide.mcu.externaltools.cubeprogrammer.macosaarch64_1.0.100.202603051304/tools/bin/STM32_Programmer_CLI \
  -c port=SWD \
  -w artifacts/signature-build-all-a2-01/Release/wolfSSL_TLS13.elf \
  -v -rst
```

Preview the 48 commands without starting hardware, then launch a new
checkpoint:

```bash
./bin/stm32-campaign-matrix --full-and-special --dry-run \
  --elf artifacts/signature-build-all-a2-01/Release/wolfSSL_TLS13.elf \
  --signature-fixtures "$bundle_dir" \
  --image sha256:f8441b826ca05305636370d2cf84975d2104c88d4fa14b79c4debfb01fb914c2

./bin/stm32-campaign-matrix --full-and-special --new-matrix \
  --elf artifacts/signature-build-all-a2-01/Release/wolfSSL_TLS13.elf \
  --signature-fixtures "$bundle_dir" \
  --image sha256:f8441b826ca05305636370d2cf84975d2104c88d4fa14b79c4debfb01fb914c2
```

Resume with the same final command without `--new-matrix`. The matrix
checks all 12 profile materials and the three A2 certificate pins in the
selected ELF before launching its first campaign. Each slot defaults to five
warmups and 30 measured attempts. This is a new cohort; earlier firmware
results are retained as separate evidence.

A2 requires a separate, immutable ML-DSA fixture with at least two valid
subtrees and certificates under one authenticated CA. The client must retain
one authentic subtree; the server must present a valid certificate and proof
for the other subtree, and advertise an admissible Standalone CA. The first
connection must never be accepted. A fresh second connection must verify the
Standalone certificate, CertificateVerify, Finished, identity, and policy.
Record both connections, the first failure reason, and the transaction energy.

A retry must not be authorized by a malformed Merkle proof, mismatching root,
wrong identity, expired certificate, invalid policy, missing/ambiguous
EncryptedExtensions list, invalid CertificateVerify, or a transport error.
The existing `MTC_LANDMARK_ERR_SCOPE` covers several causes and cannot by
itself authorize A2 fallback. The laboratory A2 branch requires that error
*and* an exact SHA-256 match to the separately generated, pinned A2 Landmark
certificate. The generated certificate is placed in subtree [1,2), while
the client retains only [0,1). This does not modify the normal Landmark
verifier or accept the first connection. The retry intent is labeled
`pinned_a2_coverage` in host evidence. A malformed or different certificate
cannot match the pin. This is a fixture-specific experiment, not general
automatic coverage discovery.

## Earlier separate-run procedure (historical)

The commands below document the earlier 12-campaign path. Use the combined
procedure above when all 48 configurations must share one firmware build.

1. Reuse the already validated two-leaf ML-DSA bundle. Its public header must
   be installed in the firmware source before building. Do not regenerate the
   credentials for these local-state variants. The pinned bundle is:

   `artifacts/signature-fixtures-landmark-unavailable-v2-20261101-20261102T090102Z-e7d5a9-20261103T111950Z-5d786d`

2. Build a fresh mode-14 ELF from this source and that bundle; flash it once.
   The previously measured ELF does not contain A1.1/A1.2. Use the same new
   ELF for all functional checks and the new matrix.

   ```bash
   python3 host/build_firmware.py \
     --output artifacts/signature-build-a1-local-01 \
     --signature-fixtures artifacts/signature-fixtures-landmark-unavailable-v2-20261101-20261102T090102Z-e7d5a9-20261103T111950Z-5d786d \
     --lab-mode 14 --instrumentation on
   ```

   The A2 server case is implemented in `docker/entrypoint.py`, which is copied
   into the image. The MT base image must contain the server-pair OpenSSL
   options `-mtc_standalone_trust` and `-mtc_landmark_cert`. The STM32 Dockerfile
   now checks these options during its build. Build a fresh MT base and then a
   fresh STM32 image tag before the functional attempt:

   ```bash
   cd /Users/joseantoniomontenegromontes/Desktop/MT
   docker build -f docker/base/Dockerfile.mtc -t mt-tls-mtc:a2-20261103 .
   cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
   docker build -f docker/Dockerfile \
     --build-arg BASE_IMAGE=mt-tls-mtc:a2-20261103 \
     -t mt-tls-lab:a2-pair-20261103 .
   ```

   Rebuild the STM32 wrapper image after the new server case choices were added:

   ```bash
   docker build -f docker/Dockerfile \
     --build-arg BASE_IMAGE=mt-tls-mtc:a2-20261103 \
     -t mt-tls-lab:a1-local-20261103 .
   ```

   Pass `--image mt-tls-lab:a1-local-20261103` to the functional attempts and matrix.

   ```bash
   ./bin/stm32-campaign-matrix --mldsa-special-only --dry-run \
     --elf artifacts/signature-build-a1-local-01/Release/wolfSSL_TLS13.elf \
     --signature-fixtures artifacts/signature-fixtures-landmark-unavailable-v2-20261101-20261102T090102Z-e7d5a9-20261103T111950Z-5d786d \
     --image mt-tls-lab:a1-local-20261103
   ```

3. Start the measurements after verifying the board, meter, flashed ELF, and
   bundle identity:

   ```bash
   ./bin/stm32-campaign-matrix --mldsa-special-only --new-matrix \
     --elf artifacts/signature-build-a1-local-01/Release/wolfSSL_TLS13.elf \
     --signature-fixtures artifacts/signature-fixtures-landmark-unavailable-v2-20261101-20261102T090102Z-e7d5a9-20261103T111950Z-5d786d \
     --image mt-tls-lab:a1-local-20261103
   ```

   Resume the newly created checkpoint with the same command without
   `--new-matrix`. The runner preserves earlier checkpoints. Each special case
   defaults to five warmups and 30 measured attempts. The 12-campaign plan
   requires the pinned two-leaf bundle.

Before measurement, build and flash new mode-14 firmware, then run one
functional A1.1 and one functional A1.2 attempt. Require a complete mode-19
or mode-20 trace, respectively, the exact local error in the UART report,
one TLS connection, and a complete PCAP byte audit. No validation command
has been executed as part of this source edit.
