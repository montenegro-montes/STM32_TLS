# MTC TLS adapter - approved and applied

The user explicitly approved application with "si acepto". The reviewed changes
are now installed in the active firmware project; mode 7 remains selected.
No compilation or runtime validation has been performed by the agent.
The original proposal files and review diff below are preserved for provenance.
Use [the active procedure](../../docs/mtc-tls-step.md) for mode 8.

## Original review proposal (historical)

Automatic approval review rejected applying the TLS integration before specific
approval because it changes certificate processing and imports the authenticated
peer key into wolfSSL. This directory contains review material only. Nothing here
is on the active CubeIDE source paths. No build, C test, Docker or board run was
performed by the agent. No application command or automatic installer is provided.

The operator's preceding mode-7 capture confirms 1,593 checks, zero failures,
result 0, passed 1, auth_result 0. The initial 90 failures and their name-vector
correction remain recorded in the active credential reference.

## Proposed change

- Replace two port symlinks with short translation-unit wrappers. They include
  pinned upstream source exactly once, without copying/editing the submodule or
  changing native structure layouts or feature macros.
- With no explicitly bound MTC connection, extension and certificate entry points
  delegate to their original native implementations.
- For one bound TLS 1.3 client with VERIFY_PEER, advertise the exact authority ID
  in provisional extension 0xca34, using the existing local TAI-04 profile.
- Require an exact singleton AvailableTrustAnchorList in EncryptedExtensions
  and an empty MTC marker in the sole Certificate entry. No classical fallback,
  PSK/resumption, TLS 1.2, DTLS, mutual authentication or landmark is supported.
- Authenticate the complete credential with the operator-validated mode-7 layer,
  using explicit identity, current caller time and local revocation policy.
- Import only that authenticated P-256 SPKI into the native peer key slot.
  Do not assign peerAuthGood or havePeerVerify. Native CertificateVerify and
  Finished, including their transcript construction/checks, remain upstream code.
- Latch errors until explicit unbind. Require unbind before wolfSSL_free.

## First proposed validation: offline mode 8

The proposed test first reruns mode 7 and its regressions, then checks 19 adapter
cases / 316 assertions. It uses public historical fixtures and an explicit test
clock, without altering the global board clock or using private keys/host I/O.
It checks ClientHello size/writing consistency, requested authority bytes, exact
server selection, framing, certificate marker, wrong name/time, corrupt signature,
missing/duplicate/truncated selection, rejection before an offer, installed peer
key equality, and that TLS peer-authentication flags remain unset.

This is a direct entry-point contract test. It is NOT a real ClientHello/record
exchange, CertificateVerify proof, Finished proof or TLS interoperability result.
Proposed values, only after approval, application, build and target execution:

```text
mtc_tls_done                1
mtc_tls_passed              1
mtc_tls_result              0
mtc_tls_checks              316
mtc_tls_expected_checks     316
mtc_tls_failures            0
mtc_tls_first_failure       0
mtc_tls_credential_result   0
```

The active mode remains 7. After approval, apply the reviewed source changes,
Refresh, select mode 8, build Release, flash and break at the NOP following
`test_mtc_tls_run()`. No host process is needed for this offline contract test.
On failure preserve first_failure, failure_case, expected and actual.

## Gates after the local contract test

1. Run classical X.509 and hybrid X.509 regressions through the wrappers.
2. Enable an explicit network client mode with current UART laboratory time,
   provisioned public trust and a matching locally supplied server private key.
3. Verify the real negotiation, certificate authentication, native
   CertificateVerify, native Finished and application exchange.
4. Reject bad CertificateVerify, bad Finished, missing/wrong selection,
   wrong credential identity, invalid dates and altered proofs/signatures.
5. Check partial reads/record fragmentation, HRR, timeout/error cleanup and alerts.
   Target RAM/flash/heap/stack remain unmeasured; do not infer measurement readiness.
6. Add landmark and hybrid MTC only after the classical standalone path passes.

TAI-05/full draft conformance, general PKIX, policy freshness and energy/timing
campaigns remain outside this increment. The adapter is pinned to one wolfSSL
revision and needs re-review on upgrades. Native extension parsing receives a
filtered parsing copy; original received/transcript bytes are never rewritten.

`files/` holds proposed destinations; `review.diff` is a review aid and explicitly
identifies the two symlink replacements. `manifest.json` records source hashes,
proposed files and the absence of runtime validation. Preserve the current port
symlink targets and mode-7 sources when applying, so rollback is straightforward.
