# MTC increment 4: CA and standalone subtree cosignatures

## Status and scope

The operator supplied a final-breakpoint mode-5 capture showing 1,158 codec
checks and the 535 Merkle checks passing, both with zero failures. Their source
and fixtures are preserved. The new mode 6 has not been compiled or run by the
agent. The operator subsequently supplied a final-breakpoint capture with
all 109 controls passing, plus the codec and Merkle regressions, with zero
failures. That accepts this increment; the next
[complete-credential increment](mtc-credential-step.md) was separately
operator-validated.

This increment authenticates the laboratory CA's representation certificate
and the configured two-signer policy, then verifies standalone signatures on
a supplied subtree root. It does not enable MTC TLS, install a TLS peer key,
or produce a server-identity acceptance verdict. Full credential binding and
leaf hostname/date/serial/revocation policy are the following increment before
TLS integration. The later menu scenarios 7–10 are separately
operator-validated; mode 6 alone does not establish their TLS results.

## Trusted inputs and supported profile

`mtc_authority_authenticate()` requires two independently provisioned SHA-256
pins: the exact representation-root DER and the exact local MCA2 authority blob.
The MCA2 pin protects the additional cosigner key and local policy; an MTC CA
certificate alone does not authenticate that extra key. Never derive these pins
from untrusted peer data and pass them back as trusted pins. This test provisions
them in const firmware data from the explicitly selected public snapshot.
MCA2 is a local format, not a standardized TLS wire credential.

The implementation is a deliberately narrow **direct-root v3 P-256/SHA-256**
path. It uses the previous bounded codec for DER structure and wolfCrypt for
SHA-256, EC public-key checks and ECDSA verification. It does not configure a
general X.509 chain engine or change wolfSSL feature macros, verification
callbacks, system trust or global critical-extension handling.

The CA loader checks all of the following:

- Both root/config pins, exact MCA2 framing and canonical decimal IDs.
- Exactly two different signer identities and different canonical P-256 SPKIs;
  the first identity must equal the configured CA ID. The second signer is a
  separately pinned local trust requirement.
- Nonzero uint16 log number, ordered inclusive serial bounds, and both bounds
  in that log's high-16-bit namespace.
- Root self-signature and CA certificate signature with ECDSA/SHA-256; matching
  inner/outer signature algorithms with absent parameters.
- Root self-issuer, CA issuer equal to root subject, v3 form, and correct
  critical CA basic constraints and key usage. This profile requires root
  keyCertSign+cRLSign and CA keyCertSign, without a pathLen constraint.
- The official trustAnchorID subject attribute (`1.3.6.1.5.5.7.25.3`) encoded
  as RELATIVE-OID and equal to the MCA2 CA ID.
- The unique critical MTC CA extension (`1.3.6.1.5.5.7.1.38`), its absent-
  parameter ECDSA/SHA-256 algorithm, serial bounds and CA SPKI reconciliation.
- Rejection of unsupported critical extensions. Only noncritical SKI/AKI
  metadata is accepted beyond the dedicated profile; other noncritical
  extensions (including unsupported EKU constraints) are rejected too.
- Real calendar/time parsing and root/CA validity at the explicit caller time.

The context is invalidated on every failed load; a prior successful authority
cannot silently survive a failed reload. It borrows immutable input buffers;
keep them alive. Contexts are trusted application objects, not serialized
peer inputs: do not forge their marker or modify them after authentication.
The caller owns a 4,096-byte codec workspace; do not overlap input, workspace,
pins or output buffers. Concurrent uses require distinct workspaces/contexts.

Local limits include 8,192-byte certificates, a 2,048-byte MCA2 blob, 79 text
characters per ID, 64 encoded ID bytes, exactly two signer keys, uncompressed
P-256 SPKIs and DER ECDSA signatures. Existing codec limits also apply. Certificate
time support is 1970–9999 with canonical UTC/Generalized Time, including calendar
checks. No memory/time/energy bounds have been established by measurement.
The implementation has no explicit heap allocation, but wolfCrypt ECC/RNG/SHA
can allocate under the current configuration. No memory-free claim is made.

## Standalone signature operation

`mtc_auth_verify_subtree()` reparses the MTCProof, rechecks the authenticated
context's validity at the supplied time, and verifies each configured signer's
signature over the MT `subtree/v1` domain-separated message. The message includes
the textual cosigner ID, **timestamp zero**, CA/log identity, uint64 start/end
and the supplied 32-byte subtree root. Canonical unknown/GREASE signatures may
be ignored, but never replace either required valid signature. The returned
mask is **3 only on success**, otherwise zero. A landmark proof without these
two signatures is rejected by this standalone operation.

The included composed vector reconstructs an entry from a real standalone TBS,
hashes it, evaluates its Merkle path and authenticates the resulting root.
This demonstrates only the planned cryptographic chain when run successfully;
leaf issuer/serial eligibility, hostname, current leaf validity, revocation and
TLS CertificateVerify still require the next credential-policy/TLS layers.

The context retains the intersection of root/CA validity. A fresh caller time
is required for every signature operation; it cannot be used after that window.
This is not checkpoint freshness, root revocation or a production clock source.

## Fixture provenance and test clock

The same explicit snapshot used by the codec is retained:
`browser-server-mtc-example-com-ecdsa-p256-n16-20261016T141813.557652Z-9192643f`.
Only `mtc-ca.der`, `mtc-representation-root.pem` and `authority.bin` were copied
to the new `host/mtc_fixtures/auth/` directory. No private keys were copied,
created, read for signing, or installed; prior fixtures remain unchanged.

The offline tests pass **1792246694 (2026-10-17T14:18:14+00:00)** explicitly as a
fixture clock. It lies inside both certificate windows. Negative vectors use
times before and after their validity; the loaded context also rejects expired
use. No global board clock is changed, no UART time is required and certificate
date checks are not disabled. This is historical fixture testing, not proof
of certificate validity at the actual date of a future run. The future TLS
caller must supply its current laboratory/trusted clock.

Pins, original public-file hashes, source hashes, test clocks and vector labels
are recorded in `mtc-auth-vectors.json`. Its `c_verifier_executed=false` records
fixture-generation scope, not an eventual operator run result. The active MT
reference is Plants-07 with TAI-04; the separate TAI-05 negotiation gap is not
resolved by this offline work.

Some negative configuration vectors deliberately update their local config
pin to test reconciliation against the still-signed CA. This simulates a bad
trusted configuration; ordinary attackers cannot update provisioned pins.
Altered certificate vectors retain the old signatures and must fail; no altered
certificate is re-signed or trusted to force a positive result.

## Run manually on the board

1. Refresh the already imported repository project so CubeIDE sees the new
   `mtc_core/mtc_auth.c` and `test_mtc_auth.c` files.
2. Set `#define LAB_RUN_TLS13 6` in `Core/Src/main.c`. Its previous mode is
   preserved in source until you change it.
3. Build **Release**, flash, and place a breakpoint on the `__NOP()` immediately
   after `test_mtc_auth_run()` in the mode-6 branch.
4. Reset/resume and allow completion. No Docker, bridge, host server, clock
   bootstrap or Enter confirmation is used.
5. Read these expected results; do not assign them:

```text
mtc_auth_done             1
mtc_auth_passed           1
mtc_auth_result           0
mtc_auth_checks           109
mtc_auth_expected_checks  109
mtc_auth_failures         0
mtc_auth_first_failure    0
mtc_auth_codec_result     0
mtc_auth_test_epoch       1792246694
```

Mode 6 first reruns mode 5's checks, which also rerun the Merkle tests:

```text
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

The counters are separate: 109 authentication controls plus 1,158 codec and
535 Merkle controls. ECDSA/RNG operations can take longer than parsing; no target
execution time is predicted. A zero code before `done=1` does not establish PASS.

On failure, save `mtc_auth_first_failure`, `mtc_auth_expected`,
`mtc_auth_actual`, `mtc_auth_failure_phase` and `mtc_auth_failure_vector`
before resetting. The first check is one-based; vector indices are zero-based.
Expected/actual stay `-999` if no comparison failed. Native crypto failures map
to the local crypto error; inspect the ECC/RNG call return in `mtc_auth.c` if
that code is reported.

| Failure phase | Meaning |
| --- | --- |
| 1 | Positive authority load/policy fields |
| 2 | Negative root, CA, MCA2, pin or clock vector; see JSON `bad_authorities` |
| 3 | Required cosignatures, GREASE, wrong context or expired context; see `proof_cases` |
| 4 | Real entry → leaf → Merkle root → required signatures |
| 5 | API arguments, resource limits and invalid/expired contexts |

If only `mtc_auth_codec_result` fails, inspect the earlier codec/Merkle diagnostic
variables. The expected test result does not imply a TLS peer verdict.

Optional instructions without serial/Docker access:

```sh
./bin/stm32-lab --mtc-auth-help
```

Menu option `a` stops the owned bridge and shows the same procedure.
For optional reproduction into a new directory, using the recorded MT sources:

```sh
python3 host/generate_mtc_auth_vectors.py --mt-root /path/to/MT --output artifacts/mtc-auth-review
diff firmware/wolfSSL_TLS13/mtc_core/mtc_auth_vectors.h artifacts/mtc-auth-review/mtc_auth_vectors.h
diff docs/mtc-auth-vectors.json artifacts/mtc-auth-review/mtc-auth-vectors.json
```

Generation encodes public test data and does not execute the C verifier.

## Regression and rollback

Modes 5 and 4 still run the separately validated codec and Merkle paths. Restore
the intended mode, rebuild/flash and run the existing TLS regression cases before
claiming this increment has preserved the full firmware behavior; date fixtures
must still represent their selected condition. No wolfSSL submodule, existing
TLS verifier, UART wire format, global trust setting or Docker image is changed.

Pre-increment versions of touched main/menu/documentation files remain under
`backups/mtc-auth-*`. Preserve local CubeIDE settings and all prior uncommitted
increments; reverting Git HEAD wholesale would discard more than this change.
Next is complete MTC credential-policy binding, then verified-key integration
into the existing TLS 1.3 path, followed by authenticated landmark state.
