# MTC increment 8: offline landmark trust store and membership

## Scope and current status

Source is prepared; compilation and target acceptance are pending. The agent
has not compiled, executed tests, started Docker/serial, or accessed the board.
The selected firmware mode remains **9**, awaiting the standalone network test.
This optional new offline test is **firmware mode 10**. It is distinct from
numbered menu scenario 10, whose landmark TLS client is still unimplemented.

The increment imports a small pinned MTS1 table and checks signature-free
landmark proof membership against its exact provisioned root and individual
trust-anchor ID. It does not yet validate a complete landmark certificate,
hostname, certificate validity/purpose/revocation, SPKI or TLS key possession.
It does not enable landmark processing in the TLS adapter or host server menu.
A membership PASS is not a credential, CertificateVerify or Finished verdict.

## Provisioned trust boundary

MTS1 contains magic, uint16 count, and 46-byte entries: uint16 log, uint48 start,
uint48 end and a 32-byte root. It is a local cache format, not a signed protocol.
The caller independently provisions its SHA-256 pin, exact CA ID/log/retained
landmark, and validity window. These must never be taken from the peer. The
module validates the existing authenticated authority marker and current time,
then checks the cache pin and scope before atomically publishing a store.
Any import error clears the complete output, including a previously good store.

This first bounded profile accepts 1-16 ordered, non-overlapping subtrees for
one exact retained landmark/log. Empty tables and mixed-log, unordered,
overlapping, duplicate or unaligned intervals are rejected. It does not offer
partial import, fallback, persistent storage or live RP update support. A real
RP deployment must independently authenticate its checkpoint, validate its
landmark schedule/subtree consistency, approve a complete cover and freshness,
and provision metadata with the cache. A digest alone does none of that.

The public offline fixture explicitly provisions **test landmark 1**, log 1,
CA 32473.101, and subtree [0,8). The expected root is copied from independently
prepared mode-7 credential vectors. It is not evaluated from the landmark path
under test. The table is a test provision of that root; it is not represented
as a complete validated RP export. Files and pins are under
`host/mtc_fixtures/landmark-store/` and `docs/mtc-landmark-vectors.json`.
The epoch 1792246694 and local validity window are offline test arguments only;
they never change global board time or the mode-9 live clock.

## Selection and membership

The encoder distinguishes an individual `caID.1.N.L` from a request group
`caID.2.N.L`. Verification requires the exact provisioned individual ID. A bare
CA ID, request group, other landmark or other log cannot be substituted. The
new module has no network negotiation hook; its selected-ID argument is an
explicit caller input for this offline boundary.

The membership function requires a canonical v3 entry, a strictly parsed
landmark proof with no cosignatures, equal entry/proof extension bytes, and an
exact cached [start,end) interval. It verifies the path and root at the given
index. On failure it clears all evidence. On success the evidence contains
only membership/index/interval/root, never a peer key or authentication flags.

The implementation is isolated in `mtc_landmark.[ch]`. A new read-only helper
in `mtc_auth.[ch]` checks the existing authenticated authority marker/scope/time;
it does not authenticate new data. The standalone credential verifier, TLS
adapter, native CertificateVerify/Finished and network client are unchanged.

## Run manually when ready

1. Finish the pending mode-9 network test when the board is available; this
   increment does not turn it into a PASS or replace that acceptance.
2. To test this independent offline block, Refresh the repository CubeIDE
   project `firmware/wolfSSL_TLS13` and set `LAB_RUN_TLS13 10` in main.c.
3. Clean/build Release and flash manually. Debug retains the baseline include
   path limitations. No Docker image rebuild, bridge or host process is needed.
4. Set a breakpoint at the `__NOP()` immediately after `test_mtc_landmark_run()`.
   Reset/resume once and let it finish without intermediate breakpoints.
5. Read these expected results; never assign them:

```text
mtc_lm_done                 1
mtc_lm_passed               1
mtc_lm_result               0
mtc_lm_checks               440
mtc_lm_expected_checks      440
mtc_lm_failures             0
mtc_lm_first_failure        0
mtc_lm_regression_result    0
mtc_lm_auth_result          0
```

The test reruns mode 8 first (316 checks), including its complete-credential,
authentication, codec and Merkle regressions. Their passing results remain
required. The 440 new checks include positive framing/ID/membership checks,
22 negative import cases, 18 negative membership cases, all 52 strict MTS1
prefixes, all 115 strict landmark-proof prefixes, capacity errors and failed
re-import invalidation. This is a planned count, not an executed result.

On failure, preserve `mtc_lm_actual`, `mtc_lm_expected`,
`mtc_lm_first_failure`, `mtc_lm_failure_phase`, `mtc_lm_failure_case`,
`mtc_lm_regression_result` and `mtc_lm_auth_result` before resetting.
Phases are 0 regression, 1 positive setup/membership, 2 import negatives,
3 membership negatives, 4 MTS1 prefixes, 5 proof prefixes, 6 capacities and
invalidation. No target timing or energy is acquired.

To display instructions without serial or Docker:

```sh
./bin/stm32-lab --mtc-landmark-help
```

Menu tool `l` displays the same procedure and stops its bridge for the offline
test. Keep or return to mode 9 for the pending standalone network run; its
breakpoint is still immediately after `mtc_network_fixture_run()`.

## Subsequent work

After this block passes, share the existing certificate identity/date/purpose/
revocation checks with a full landmark credential verifier, enforce negotiated
individual selection in the adapter and add real TLS landmark tests. Preserve
standalone behavior and require its regressions before that integration.
Native negative CertificateVerify/Finished controls, hybrid network acceptance,
resource characterization, timing and energy remain pending.
