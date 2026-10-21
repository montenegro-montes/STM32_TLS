# MTC increment 5: complete restricted standalone server credential

## Status and boundary

The operator's mode-6 debugger capture shows 109 CA/cosignature checks passing,
alongside 1,158 codec and 535 Merkle checks, with zero failures. That accepts
the prior authentication increment. Those source files are preserved.

This increment adds the complete credential-policy binding for the local
standalone server profile. Its sources and public vectors have been prepared
and reviewed, but the agent has not compiled firmware, run C tests, started
Docker or operated the board. The operator confirmed mode 7 on target: 1,593 checks, zero failures, result 0 and passed=1.

Success means a credential binds the expected DNS server name and a usable
P-256 public key under the caller's authenticated authority, clock and explicit
revocation policy. It does **not** prove key possession, TLS negotiation,
CertificateVerify or Finished. Integrating those checks into wolfSSL is the
following increment. No MTC TLS scenario is enabled here.

## New operation and checks

`mtc_standalone_verify_credential()` accepts a full DER MTC Certificate, the
previously authenticated immutable authority, an explicit-length expected DNS
name, caller time, a required local policy, caller-owned workspace and output.
It performs these checks before publishing any key:

1. Bounded certificate/proof framing, exact EOF, zero unused BIT STRING bits,
   v3 TBS and matching inner/outer `id-alg-mtcProof` with absent parameters.
   A conventional ECDSA/X.509 certificate cannot count as MTC success.
2. Canonical reconstruction of MTCLogEntry using the **same exact** MTC extension
   bytes from MTCProof. Serial/signature omission and SPKI SHA-256 substitution
   follow the already validated codec; no X.509 field is repaired or normalized.
3. A positive uint64 serial in the authority's inclusive min/max range and the
   configured high-16-bit log. The low 48 bits supply the actual inclusion index.
4. Issuer equal to the official trustAnchorID RELATIVE-OID distinguished name
   of the authenticated CA, not a textual common-name substitute.
5. Explicit local serial-revocation ranges and valid inclusive leaf dates,
   with calendar checks. Unknown/expired authority time also fails closed.
6. Mandatory end-entity/server purpose: critical basicConstraints CA:FALSE,
   critical digitalSignature-only keyUsage, and exact serverAuth-only EKU.
7. A matching SAN DNS name under the exact local hostname profile below;
   the subject CN is never a fallback identity.
8. A canonical uncompressed P-256 SPKI and a valid on-curve EC public point.
9. SHA-256 leaf hashing and the bounded Merkle path at the certificate's index.
   The resulting root must be authenticated by both required standalone signers,
   using the existing authenticated CA-plus-additional-signer policy.

The authority's validity is checked again inside the signature layer. No
fallback to landmark trust or classical authentication is attempted. Failure
clears the entire output, including previously verified SPKI/name views and
flags. Only complete success publishes `verified=1` and signer mask 3.

## Supported local profile

This is a bounded direct-MTC server profile, not general-purpose PKIX validation
or full draft/TLS conformance. It supports v3, P-256 peer keys, SHA-256 trees,
standalone cosignatures and the previously pinned direct-root authority model.
The active local reference remains Plants-07 with TAI-04; the separate TAI-05
negotiation gap is not resolved by offline credential tests.

Expected names and SAN DNS values must be ASCII DNS names with valid labels,
maximum 253 bytes / 63 bytes per label. Comparison folds ASCII letter case only.
Wildcards, raw Unicode, embedded NULs, empty labels, trailing dots, IP literals
and CN fallback are rejected. Punycode A-label conversion, if needed, belongs
to the trusted caller. SANs may contain at most 32 entries, all of DNS type;
other GeneralName forms are outside this profile and rejected.

The required basic constraints, key usage and EKU encodings intentionally match
the existing MT public server fixtures. Other purpose combinations are rejected,
even when another general X.509 verifier could permit them. Beyond BC/KU/EKU/SAN,
only noncritical SKI/AKI metadata is allowed. Unknown critical or unsupported
noncritical extensions are rejected, including constraints that this profile
does not interpret. This avoids silently ignoring security-relevant policy.

Revocation policy is a required trusted application object containing up to
16 inclusive, strictly ordered, nonoverlapping uint64 serial ranges. An explicit
empty list means **no locally configured revoked serials**, not proof of public
revocation coverage. NULL policy, missing range storage, reversed, overlapping,
unordered or excessive ranges fail. No remote revocation retrieval, policy
signature/update protocol or freshness assurance is added by this increment.

Full credential input is capped at 16,384 bytes; the existing 4,096-byte TBS/entry,
8,192-byte proof and codec limits still apply. Workspace is 4,096 caller-owned
bytes. Input, expected name, authority, policy, workspace and output must not
overlap or be mutated during a call. Output SPKI and matched SAN borrow the
immutable certificate buffer: keep it alive until the TLS consumer has copied
or decoded the verified public key. Do not serialize contexts from peer data.

No global trust, clock, UART format, wolfSSL feature macros, or existing TLS
verification path has been changed. The new layer has no explicit allocation,
but wolfCrypt SHA/ECC/RNG can allocate. Actual flash, peak heap/stack, time and
energy remain unmeasured. No measurement results are produced by this test.

## Public fixtures and negative controls

The initial target run completed 1,593 checks with 90 failures. The first was
a name rejection in vector 1: positive vectors 1-15 incorrectly requested
`server.mtc.example.com` although their SANs are `member-1.lab` through
`member-15.lab`. Each failed positive contributed six failed checks. The
expected names and lengths are corrected; certificate/proof bytes and strict
hostname verification are unchanged. Expected identities are explicit fixture
policy, and the generator now rejects inconsistent positive fixture names.
The operator confirmed the corrected run: 1,593 checks, zero failures, result 0 and passed=1.

The same pinned 16-entry ECDSA-P256 MT snapshot is used. All 16 original standalone
certificates are positive vectors, covering indices 0–15 and both aligned
subtrees. Additional positives cover case-insensitive expected names, GREASE
cosignatures and revocation lists that do not contain the selected serial.
The input has 16 distinct entries and 16 distinct peer keys; key/index negative
vectors are selected from actual distinct values, not assumed distinct.

There are 21 positive and 67 negative complete-credential cases,
plus all 624 strict prefixes of the reference certificate and API/limit tests.
Negative cases cover issuer/serial/log/index substitution, altered SAN and peer
key, invalid points/curves, dates/calendar, server-purpose extensions, truncated
or altered paths, missing/corrupt signatures, classical X.509 and landmark
credentials, revocation policy and invalid authority contexts. Every failed
case must invalidate a previously successful output, not merely return an error.

Altered certificate fields retain their old proof/signatures and must fail.
No altered certificate is signed to force a positive result. Only public inputs
are read; no private keys, new anchors or system trust changes are involved.
Vector generation uses the explicit MT encoder and hashlib, not the C verifier.
Exact bytes, expected error codes, policy/context modes, source/input hashes,
counts and labels are in `mtc-credential-vectors.json`.

The offline epoch is **1792246694** (the same explicit historical fixture
clock as mode 6). Root, CA and leaf validity checks stay enabled. Negative
vectors exercise future, expired and invalid-calendar leaves; the global board
clock is not modified. Passing historical fixtures is not evidence that they
will be valid at a future actual test date. The TLS caller will need to supply
its current trusted/laboratory time and appropriate fresh local policy.

## Run manually in CubeIDE

1. Refresh the repository project so CubeIDE discovers `mtc_core/mtc_credential.c`
   and `test_mtc_credential.c`.
2. Change **only the execution mode** to `#define LAB_RUN_TLS13 7` in
   `Core/Src/main.c`. `tls_verify_case` is unused in offline mode 7. The
   previously selected mode is preserved until you change it.
3. Build **Release**, flash and set a breakpoint on the `__NOP()` immediately
   after `test_mtc_credential_run()` in the mode-7 branch.
4. Reset/resume once and let all tests finish. No Docker, UART bridge, host
   server, time bootstrap or Enter confirmation is needed.
5. Inspect:

```text
mtc_cred_done             1
mtc_cred_passed           1
mtc_cred_result           0
mtc_cred_checks           1593
mtc_cred_expected_checks  1593
mtc_cred_failures         0
mtc_cred_first_failure    0
mtc_cred_auth_result      0
```

Mode 7 first reruns mode 6 and its nested regressions. Also require:

```text
mtc_auth_done            1
mtc_auth_passed          1
mtc_auth_result          0
mtc_auth_checks          109
mtc_auth_failures        0
mtc_codec_done           1
mtc_codec_passed         1
mtc_codec_result         0
mtc_codec_checks         1158
mtc_codec_failures       0
mtc_selftest_done        1
mtc_selftest_passed      1
mtc_selftest_result      0
mtc_selftest_checks      535
mtc_selftest_failures    0
```

These are separate counters, not a single combined count. No duration is
predicted; wait for `done=1`. Expected/actual diagnostics remain `-999` if no
comparison fails. On failure, save `mtc_cred_first_failure`,
`mtc_cred_expected`, `mtc_cred_actual`, `mtc_cred_failure_phase`,
`mtc_cred_failure_vector` and `mtc_cred_failure_offset` before resetting.

| Failure phase | Meaning |
| --- | --- |
| 1 | Loading the authenticated authority for these tests |
| 2 | Full credential vector; zero-based index into JSON cases |
| 3 | Strict-prefix rejection; offset is the truncated byte length |
| 4 | API arguments, limits and output clearing |

Failure check numbers are one-based. If only `mtc_cred_auth_result` fails,
inspect the previous auth/codec/Merkle diagnostics. The final credential output
may be empty after the intentionally negative tests; the global test verdict
and counters above are the acceptance checks, not a last peer-key view.

Optional instructions can be displayed without opening serial or Docker:

```sh
./bin/stm32-lab --mtc-credential-help
```

Menu tool `c` shows the procedure and stops its owned bridge. **Firmware mode 7
is unrelated to numbered menu scenario 7**: the latter is the still-unavailable
standalone TLS test. This increment does not enable that numbered scenario.

Optional fixture reproduction into a new directory, with the recorded MT source:

```sh
python3 host/generate_mtc_credential_vectors.py --mt-root /path/to/MT --output artifacts/mtc-credential-review
diff firmware/wolfSSL_TLS13/mtc_core/mtc_credential_vectors.h artifacts/mtc-credential-review/mtc_credential_vectors.h
diff docs/mtc-credential-vectors.json artifacts/mtc-credential-review/mtc-credential-vectors.json
```

No generation is required before compiling: the generated vectors are present.
The generator rejects changed public input hashes and an existing output directory;
generation does not execute a target/C verification test.

## Acceptance and return to earlier paths

Accept this increment only when all mode-7 values and earlier regression flags
match the expected results. The agent has not executed them. Restore mode 6,
5 or 4 and rebuild/flash to rerun the earlier offline blocks. Before claiming
full regression coverage, rerun the classical and hybrid TLS cases in their
own modes and only while the selected date fixtures have the required condition.

Pre-increment main/menu/documentation copies are retained locally under
`backups/mtc-credential-*`. Existing uncommitted increments and local CubeIDE
settings/workspace data are preserved. Do not reset Git HEAD wholesale to undo
only this increment. No commit/push is performed here.

Mode 7 has passed. The next increment integrates the authenticated credential and peer key into
wolfSSL's TLS 1.3 negotiation/CertificateVerify path, with no classical fallback
counted as MTC. Authenticated landmark state remains a later, separate step.
