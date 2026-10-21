# MTC increment 3: bounded proof and log-entry codec

## Status

The operator supplied a debugger capture showing the mode-4 Merkle test stopped
at its final breakpoint with `done=1`, `passed=1`, `result=0`, `checks=535` and
`failures=0`. This is target evidence for that primitive. Its sources and test
vectors are preserved. It does not independently bind an ELF hash to flashed
bytes or establish full MTC/TLS conformance.

The new codec is prepared and reviewed in source only. The agent generated
public input/vector files but did not execute the C harness, compile firmware,
run Docker or operate the board. The operator subsequently provided a final-
breakpoint capture with all 1,158 codec checks passing and all 535 Merkle checks
passing, with zero failures. That accepts this codec increment. The next
[CA/cosignature increment](mtc-auth-step.md) was separately operator-validated.
No commit or push is performed as part of this increment.

## API and implemented profile

`mtc_core/mtc_codec.c` adds three APIs:

- `mtc_proof_parse()` parses exact `MTCProof` bytes, without a surrounding DER
  BIT STRING header or its unused-bit count. It reads the extensions uint16
  vector, uint48 start/end, inclusion uint16 vector, and **uint24** cosignature
  vector. Duplicate/unordered extensions or signer IDs are rejected. Signer
  IDs have canonical uint64 base-128 components and length-first/lexicographic
  ordering. Exact EOF is mandatory.
- `mtc_log_entry_from_tbs()` receives a complete DER TBSCertificate SEQUENCE
  and exact MTC extension-vector contents. It produces the uint16-prefixed
  extensions and `tbs_cert_entry(1)` followed by DER **contents**, without an
  outer TBSCertificateLogEntry SEQUENCE. It omits serial and signature fields,
  copies version/issuer/validity/subject/optional fields byte-for-byte, retains
  the SPKI AlgorithmIdentifier and inserts OCTET STRING SHA-256(full SPKI DER).
- `mtc_log_entry_parse()` validates local `null_entry(0)` and v3
  `tbs_cert_entry(1)` encodings. Null entries cannot have a payload. The v3
  payload requires a 32-byte SPKI hash and ordered optional fields.

The DER walk is iterative and bounded. It checks minimal definite lengths,
INTEGER/BOOLEAN/OID/BIT STRING and supported string forms (including UTF-8),
SET ordering and canonical UTC/Generalized Time text forms. Name and X.509 Extension field shapes are checked; duplicate
extension OIDs and explicit default `critical=FALSE` are rejected. The codec
rejects unsupported versions/types instead of silently normalizing them.
These are structural/profile checks. Date calendar/policy validation, hostname
matching, public-key algorithm policy, unknown critical-extension policy and
full certificate authentication remain work for the authenticated client path.
No TLS/X.509 verification checks have been disabled.

Views borrow their input bytes; keep input alive and immutable. Callers must not
overlap input/output buffers. Parse views, reconstructed bytes and output lengths
are published only on success. The codec has no explicit heap allocation;
wolfCrypt SHA-256 can allocate internally under the existing small-stack
configuration. Real stack/heap/flash costs remain unmeasured.

## Explicit local limits

| Resource | Limit |
| --- | --- |
| Encoded proof | 8,192 bytes |
| MTC extensions contents | 512 bytes |
| TBS and reconstructed entry | 4,096 bytes each |
| Inclusion path | 48 SHA-256 siblings / 1,536 bytes |
| Cosignatures | 8 |
| Signer identifier | 64 bytes |
| Each signature | 512 bytes |
| DER walk | 12 frames, 512 values |
| X.509 extensions | 32 |

The certificate/log-entry profile is v3 with SHA-256 tree hashing; these bounds
are not full draft maxima or arbitrary-algorithm support. Proof parsing permits
empty and opaque signatures, including GREASE values, as structural data.
A parsed signature is never treated as verified. The parser checks subtree
bounds/alignment; actual inclusion requires the Merkle evaluator and leaf index.
Unknown well-formed MTC extensions remain byte-exact, not reordered or discarded.

## Public reference vectors

The selected snapshot is
`browser-server-mtc-example-com-ecdsa-p256-n16-20261016T141813.557652Z-9192643f`.
Only public DER files and a reduced public manifest were copied into
`host/mtc_fixtures/codec/`; no private key or new trust anchor is installed.
Historical fixtures are not replaced. This increment preserves their dates;
format tests do not establish that these certificates are currently valid.

The generator uses the explicit MT Python encoder (`core.entry()` and proof
codecs) and hashlib. Oracle source and input hashes, exact expected entries,
malformed-case labels and expected check counts are in `mtc-codec-vectors.json`.
The active local reference identifies Plants-07 and TAI-04. This increment does
not resolve the separate TAI-05 negotiation gap or claim full draft conformance.

There are 5 positive proof vectors, 4 reconstruction vectors,
6 positive entries, and 63 malformed vectors. The target also
rejects every strict prefix of each positive proof and checks that failed
operations preserve outputs. Cases cover uint24 framing, canonical unknown
extensions, signer order/duplicates/base-128 overflow, bounds, malformed DER,
version/field ordering, SPKI hash size, capacity and input pointers.

Two end-to-end **codec/inclusion** vectors reconstruct entries from real public
standalone and landmark certificates, hash them, and compare the resulting path
root with an oracle root derived from the same 16-entry snapshot. These roots
are test expectations, not authenticated CA/checkpoint state. No cosignature,
CA hierarchy, server identity or TLS CertificateVerify is verified here.

## Run on the board

1. In the already imported repository project, Refresh so CubeIDE discovers
   `mtc_core/mtc_codec.c` and `test_mtc_codec.c`. The existing source/include
   paths already cover that directory; no additional CubeIDE project change
   is needed. Preserve any local IDE configuration changes.
2. Set `#define LAB_RUN_TLS13 5` in `Core/Src/main.c`. The selected mode 4 was
   preserved when this increment was written; it is not changed automatically.
3. Build **Release** and flash manually.
4. Break on the `__NOP()` immediately after `test_mtc_codec_run()` in the mode-5
   branch. Reset/resume once. No Docker, UART bridge, host server or Enter
   permission is needed.
5. Inspect the new results:

```text
mtc_codec_done             1
mtc_codec_passed           1
mtc_codec_result           0
mtc_codec_checks           1158
mtc_codec_expected_checks  1158
mtc_codec_failures         0
mtc_codec_first_failure    0
mtc_codec_merkle_result    0
```

Mode 5 first executes the unchanged Merkle regression. Also require:

```text
mtc_selftest_done          1
mtc_selftest_passed        1
mtc_selftest_result        0
mtc_selftest_checks        535
mtc_selftest_failures      0
```

This means 1158 codec checks **plus** 535 Merkle checks, in separate counters.
Expected/actual diagnostic variables remain `-999` when no comparison fails.
If a comparison fails, preserve `mtc_codec_first_failure`, `mtc_codec_expected`,
`mtc_codec_actual` and `mtc_codec_failure_phase/vector/offset` before resetting.
Vector numbers and offsets are zero-based; failure check numbers are one-based.

| Failure phase | Meaning |
| --- | --- |
| 1 | Proof parsing, round trip or strict-prefix rejection; offset is prefix length |
| 2 | TBS reconstruction, exact bytes or leaf hash |
| 3 | Log-entry parsing |
| 4 | Malformed input; vector label is in the JSON manifest's invalid group |
| 5 | Real standalone/landmark codec-to-Merkle chain |
| 6 | API arguments, local limits and output capacity |

If only `mtc_codec_merkle_result` fails, inspect `mtc_selftest_first_failure`
and the old Merkle diagnostic variables. A zero result before `done=1` never
establishes success.

Instructions can also be displayed without serial access or Docker:

```sh
./bin/stm32-lab --mtc-codec-help
```

The menu's `p` option stops its owned bridge and shows the same procedure.
No timing, peak-memory or energy samples are acquired.

## Optional manual fixture reproduction

No reproduction is needed before building: generated vectors are checked in.
If desired, use the exact reference source version recorded in the JSON and a
new destination directory:

```sh
python3 host/generate_mtc_codec_vectors.py --mt-root /path/to/MT --output artifacts/mtc-codec-review
diff firmware/wolfSSL_TLS13/mtc_core/mtc_codec_vectors.h artifacts/mtc-codec-review/mtc_codec_vectors.h
diff docs/mtc-codec-vectors.json artifacts/mtc-codec-review/mtc-codec-vectors.json
```

The generator reads the copied public fixtures, refuses changed input hashes
and an existing output directory, and records oracle source hashes. Running
it creates fixture data, not C or target test evidence.

## Acceptance, regression and rollback

Accept this increment only after the target reports both counters and PASS
flags above. Then restore the intended TLS mode, rebuild/flash and rerun the
classical/hybrid regressions while each fixture still has its required temporal
condition. No MTC TLS scenario 7–10 is enabled by this codec.

For the already validated Merkle path, select mode 4 and rebuild/flash.
Pre-increment versions of touched main/menu/documentation files are retained
locally under `backups/mtc-codec-*`. The previously added uncommitted Merkle
sources and local IDE/workspace edits are preserved. Reverting to Git HEAD alone
would remove more than this increment, so do not use a blanket reset.

Next: authenticate the MTC CA/authority policy and standalone cosignatures,
then integrate the verified credential/key into wolfSSL's TLS handshake.
Landmark authenticated-state/freshness handling follows separately.
