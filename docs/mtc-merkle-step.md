# MTC increment 2: bounded Merkle primitives

## Status and acceptance boundary

On 2026-10-20 the operator reported that all currently available functional
scenarios work. This records operator confirmation of the classical X.509
cases and positive hybrid path through the host workflow. It is not an automated
transcript audit, firmware readback, or measurement campaign.

This increment adds a shared primitive for the future standalone and landmark
verifiers. Sources and public vectors have been prepared and reviewed only.
The agent has not built firmware, run tests, launched Docker, or used the board.
The operator subsequently supplied a final-breakpoint debugger capture with
all 535 checks passing (`done=1`, `passed=1`, `result=0`, `failures=0`).
That target result accepts the Merkle primitive increment. The following codec
increment has its own [validated procedure](mtc-codec-step.md).

## Added behavior

`firmware/wolfSSL_TLS13/mtc_core/mtc_merkle.c` uses the existing wolfCrypt
SHA-256 configuration to calculate `SHA256(0x00 || serialized_entry)` and fold
siblings using `SHA256(0x01 || left || right)`. The iterative evaluator accepts
an already hashed leaf, an absolute index, an aligned half-open subtree, and
raw sibling hashes in leaf-to-root order. It rejects invalid uint48 positions,
misalignment, empty intervals, incomplete/extra/non-multiple proofs, and inputs
outside local limits. Outputs are published only on successful calculation.

The bounds and ordering follow the inspected MT `mtc_eval()` and Python
`valid_subtree()` / `evaluate()` paths. Their exact inspected source hashes are
in `mtc-merkle-reference.json`. The active MT header identifies its implementation
as `draft-ietf-plants-merkle-tree-certs-07`; this increment does not claim full
conformance or reuse the older browser-client draft-05 header.

Local limits are 4,096 bytes per serialized entry and 48 sibling hashes
(1,536 bytes), with `end < 2^48`. These are explicit implementation limits,
not acceptance of arbitrary credentials. There is no recursion, filesystem,
desktop crypto library, or explicit heap allocation in the added core. Actual
wolfCrypt stack/heap usage under the existing configuration has not been
measured. In particular, the existing `WOLFSSL_SMALL_STACK` path in wolfCrypt
SHA-256 can allocate its schedule internally; the core is not claimed to be
allocation-free as a whole. Test scratch occupies 1,568 static bytes; test
vectors are const data.
Flash size, linker placement and peak RAM/stack remain to be measured.

The leaf-hash API does not reconstruct or parse MTCLogEntry from certificate DER.
Tests use synthetic byte strings, including empty bytes solely for the hash
primitive. An inclusion root must eventually be authenticated independently:
matching a root supplied by an attacker proves no trust or server identity.
This increment adds no credential parser, MTC CA validation, cosigner policy,
checkpoint freshness, revocation checks, TLS negotiation, or CertificateVerify
key installation. The later TLS menu scenarios 7–10 are separately
operator-validated; this Merkle test alone does not establish them.

## Run on the board

1. Use the repository project at `firmware/wolfSSL_TLS13`. The original sibling
   `STM32CubeIDE/wolfSSL_TLS13` has no `mtc_core` sources. If CubeIDE currently
   points there, import the repository project in a separate workspace to avoid
   the same project-name conflict; preserve the original project and builds.
2. Refresh/reopen the repository project so CubeIDE loads its updated
   `.cproject`. In `Core/Src/main.c`, set `#define LAB_RUN_TLS13 4`. The default
   mode is chosen manually. `tls_verify_case` is unused in mode 4.
3. Build the **Release** configuration manually and flash its ELF. This step
   requires no Docker image or running UART bridge. The baseline Debug include
   paths still need their separate review before using that configuration.
4. Set a breakpoint on the `__NOP()` immediately after
   `test_mtc_merkle_run()` in the `LAB_RUN_TLS13 == 4` branch of `main.c`.
5. Reset/resume and inspect:

```text
mtc_selftest_done            1
mtc_selftest_passed          1
mtc_selftest_result          0
mtc_selftest_checks          535
mtc_selftest_expected_checks 535
mtc_selftest_failures        0
mtc_selftest_first_failure   0
```

`mtc_selftest_expected` and `mtc_selftest_actual` remain `-999` when all
comparisons pass. If a comparison fails, save these two values and
`mtc_selftest_first_failure` before resetting. The failure number is the
one-based check position in `test_mtc_merkle.c`, including its vector loop.
A zero result before `done=1` is insufficient. No server-side result is involved.

The same instructions are available without serial access or Docker:

```sh
./bin/stm32-lab --mtc-merkle-help
```

The interactive menu also provides `m`, which stops its bridge and shows the
procedure. It neither builds/flashes nor evaluates the target's variables.
Save the values manually with the ELF identity; for example after building:

```sh
python3 host/prepare_run.py --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf
```

That command hashes the selected file; it does not verify what is on the board.
Do not interpret elapsed debugger/host time as target compute or energy.

## Vector coverage and reproduction

The checked-in header and `mtc-merkle-vectors.json` contain 48 positive vectors
from an independent Python hashlib oracle using recursive splitting. These
cover all leaf positions in trees of 1, 2, 3, 5, 8 and 16 leaves, aligned nonzero
starts, a singleton near the uint48 boundary, an empty hash input, and logical
trees of `2^48-1` repeated leaves without allocating such trees. The latter
exercise up to 48 siblings and high-bit indices. The target harness also checks
altered leaves/roots/siblings, truncated and extra proofs, invalid pointers,
alignment/range/length limits and preservation of output on a short proof.

Public fixture generation is not execution of the C verifier. To reproduce
files manually in a new directory (the generator refuses an existing directory):

```sh
python3 host/generate_mtc_merkle_vectors.py --output artifacts/mtc-vectors-review
diff firmware/wolfSSL_TLS13/mtc_core/mtc_merkle_vectors.h artifacts/mtc-vectors-review/mtc_merkle_vectors.h
diff docs/mtc-merkle-vectors.json artifacts/mtc-vectors-review/mtc-merkle-vectors.json
```

## Regression and return to the baseline

After mode 4 passes, restore the intended `LAB_RUN_TLS13` mode and rebuild/flash
before resuming TLS tests. Retest classical valid, CA rejection, hostname
rejection and hybrid success; run date cases only while the fixture still has
the required temporal condition. The UART protocol, existing TLS clients,
CA fixtures, wolfSSL submodule and image have not been changed by this increment.
The operator must check these regressions; the agent has not run them.

Changing mode back to 3 restores the hybrid execution path. The pre-increment
source revision is `1c482ae8e20d9627e30811877d9f94438c130f5e`; a private local
backup of touched files is also retained under `backups/mtc-merkle-*`. Preserve
local edits and build artifacts when restoring any earlier source version.

## Following increments

1. Parse bounded MTCProof and reconstruct canonical MTCLogEntry, with malformed
   encoding tests and cross-implementation public certificate vectors.
2. Authenticate the MTC CA/policy and implement standalone signature validation,
   including required cosigner coverage and negative cases.
3. Add wolfSSL negotiation, credential processing and verified peer-key transfer
   for standalone TLS, retaining hostname/date checks and CertificateVerify.
4. Add authenticated landmark/subtree state, freshness/rollback policy and the
   landmark TLS path. Then cover both key-exchange groups.
5. Add phase instrumentation and validate memory/time/energy acquisition before
   running comparative campaigns. No measurement acceptance is implied here.
