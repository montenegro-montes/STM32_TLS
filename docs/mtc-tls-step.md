# MTC increment 6: wolfSSL adapter, offline mode 8

## Status and scope

The user explicitly approved applying the reviewed adapter. Its source and local
contract tests are installed in the active repository firmware project. The
operator confirmed mode 8 on the board on 2026-10-21: 316 checks, zero
failures and result 0. The agent did not build, flash or operate the board.
Select the firmware mode manually for each reproduction.

The preceding operator screenshot confirms mode 7 passed all 1,593 credential
checks with zero failures, result 0, passed 1 and auth_result 0. Its auth, codec
and Merkle regressions remain part of the new test.

This increment checks the boundary between authenticated MTC credentials and
wolfSSL. Passing it is not proof of a real TLS exchange, native CertificateVerify,
native Finished, draft conformance or measurement readiness.

## What changed

`wolfcrypt_port/tls.c` and `tls13.c` were symlinks to the pinned wolfSSL sources.
They are now short wrapper translation units including those same upstream files
exactly once. They redirect only extension entry points and TLS 1.3 peer-certificate
processing to `mtc_core/mtc_tls_port.c`. The submodule, structure layouts,
`user_settings.h`, native CertificateVerify and native Finished remain unchanged.
The existing `mtc_core` source/include entries cover the new files.

The adapter supports one explicitly bound TLS 1.3 client connection, matching the
bare-metal UART laboratory. Unbound connections delegate to their native entry
points. Bound connections require VERIFY_PEER, the exact authority request and
server selection, a single server Certificate entry with an empty MTC marker,
and complete standalone credential validation before key import. Errors are
latched until unbind. Call unbind before freeing the SSL object.

For the local reference profile, the provisional extension is 0xca34. The
ClientHello requests the authenticated authority's bare CA ID; EncryptedExtensions
must contain that exact singleton AvailableTrustAnchorList. No fallback,
PSK/resumption, DTLS, TLS 1.2, mutual authentication or landmark is implemented.
Other Certificate-entry extensions are rejected in this restricted increment.
This remains the local Plants-07/TAI-04 profile, not full TAI-05 conformance.

The installed P-256 key is decoded from the verified SPKI and owned by wolfSSL;
no borrowed certificate buffer is retained. The adapter sets havePeerCert but
never assigns peerAuthGood or havePeerVerify. Native CertificateVerify must
establish peer key possession, and native Finished must validate its transcript
when a real network client is enabled. Filtered extension copies are used only
for native parsing; received/transcript bytes are not rewritten.

## Run manually in STM32CubeIDE

1. Open the repository project at `firmware/wolfSSL_TLS13` and Refresh it.
2. In `Core/Src/main.c`, change the execution mode to:

   ```c
   #define LAB_RUN_TLS13 8
   ```

   `tls_verify_case` is unused in this offline mode.
3. Clean the project, build **Release**, and flash manually. Cleaning ensures
   both former symlink translation units are rebuilt as wrappers.
4. Put a breakpoint on the `__NOP()` immediately after `test_mtc_tls_run()` in
   the mode-8 branch. Reset/resume once and let the tests complete.
5. Inspect the expected values below. Do not assign them in code or the debugger.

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

No host process, Docker image rebuild, UART bridge, time bootstrap or Enter
confirmation is required. The test uses the explicit historical fixture epoch
1792246694 through a local callback; it does not change the global board clock.
A future network client must supply current time and valid current trust/policy.

The test first reruns mode 7, which reruns the earlier suites. Also require:

```text
mtc_cred_passed          1
mtc_cred_checks          1593
mtc_cred_failures        0
mtc_auth_passed          1
mtc_auth_checks          109
mtc_auth_failures        0
mtc_codec_passed         1
mtc_codec_checks         1158
mtc_codec_failures       0
mtc_selftest_passed      1
mtc_selftest_checks      535
mtc_selftest_failures    0
```

## Local cases and diagnostics

The 316 assertions include initialization, 19 adapter cases, public-key equality,
cleanup and null-state checks. They call actual wrapped extension entry points
and the same certificate handler selected by the TLS 1.3 wrapper. They do not
send records or call wolfSSL_connect.

| Case | Control |
|---|---|
| 0 | Valid selection and credential; imported key equals expected public point |
| 1 | Nonempty Certificate request context |
| 2 | Empty or inconsistent certificate list |
| 3 | Zero certificate length |
| 4 | Oversized certificate length |
| 5 | Missing MTC marker |
| 6 | Nonempty MTC marker |
| 7 | Duplicate MTC marker |
| 8 | Wrong marker extension type |
| 9 | Trailing Certificate message byte |
| 10 | Extra certificate-list data |
| 11 | Wrong expected DNS name |
| 12 | Expired/unknown caller time |
| 13 | Corrupted required cosignature |
| 14 | Wrong available authority |
| 15 | Duplicate available-authority extension |
| 16 | Missing available-authority extension |
| 17 | Truncated available-authority extension |
| 18 | Server selection before a ClientHello offer |

Every case checks exact cursor behavior, peer-key availability, credential flags
and the absence of premature native handshake-authentication flags. Each SSL
object is unbound and freed; error state must not carry into the next case.

If compilation fails, preserve the first compiler/linker error. If a target
check fails, preserve these values before resetting:

```text
mtc_tls_first_failure
mtc_tls_failure_case
mtc_tls_expected
mtc_tls_actual
mtc_tls_checks
mtc_tls_failures
mtc_tls_credential_result
```

The outer test returns -14900 on failure. Adapter errors are -14801 (state),
-14802 (framing), -14803 (negotiation), and -14804 (native key import).
Credential validation retains its -146xx errors. Initialization can also report
native wolfSSL errors. Expected/actual remain -999 if no mismatch was recorded.

Instructions can also be displayed manually from the repository root:

```sh
./bin/stm32-lab --mtc-tls-help
```

This help path returns before opening serial or Docker. Interactive menu tool
`t` stops its owned bridge and displays the procedure. Numbered TLS menu scenario
8 runs the validated hybrid standalone network client; it is distinct from
firmware execution mode 8.

## Reproduction, additional controls and rollback

The operator subsequently passed the classical five-case X.509 suite, hybrid
X.509, standalone MTC P-256/hybrid and landmark MTC P-256/hybrid through the
current wrappers. Those real connections provide separate MTC selection,
authenticated credential, native CertificateVerify/Finished and application
observations. Dedicated malformed native CertificateVerify/Finished controls,
fragmentation, HRR, timeout/error cleanup, alerts, memory and energy remain
separate future work. Do not count an offline adapter PASS alone as a TLS PASS.

Original symlinks and main/menu/docs are preserved under the backup path recorded
in `mtc-tls-reference.json`. Restore only the affected files to roll back this
increment; preserve earlier uncommitted increments and CubeIDE settings. Merely
selecting mode 7 does not remove the compiled wrappers. The original proposal
files/diff remain historical review material, while the reference JSON records
hashes of installed files. No commit or push is performed in this increment.

## Release build repair (2026-10-21)

The operator build reported an unconditional access to `WOLFSSL.peerVerifyRet`.
The pinned wolfSSL declares this member only with `OPENSSL_EXTRA`,
`OPENSSL_EXTRA_X509_SMALL`, or `OPENSSL_ALL`. The adapter now uses that same
condition for its assignment. No compatibility feature is enabled by this fix.
Native CertificateVerify and Finished handling remains unchanged.

After refreshing the project, clean and build Release again. Keep the execution
mode selected for your intended test; this repair does not change it. The agent
inspected the source only and did not compile or execute tests. The later operator mode-8 and network results cover this repaired source.

## Pre-ClientHello bind repair (2026-10-21)

The operator reached check 8 and failed the initial `mtc_tls_bind()` call.
Credential regression checks passed (1,593 checks, zero failures). A fresh
`wolfSSL_new()` object has its configured TLS version but not the negotiated
`options.tls1_3` flag. Binding must work before ClientHello, so compatibility
now checks the exact TLS 1.3 protocol major/minor version instead. The adapter
does not write the negotiated flag, authentication flags, or verification mode.
All other compatibility requirements remain in place.

Refresh, rebuild Release, flash, and rerun mode 8 at the final breakpoint.
The expected total remains 316 checks. If it fails, inspect `mtc_tls_case`,
`mtc_tls_first_failure`, `mtc_tls_failure_case`, `mtc_tls_expected` and
`mtc_tls_actual`. No build or test was executed by the agent after this repair.

## Operator target acceptance (2026-10-21)

The operator debugger screenshot at the final mode-8 breakpoint confirms
`mtc_tls_done=1`, `mtc_tls_passed=1`, `mtc_tls_result=0`,
`mtc_tls_checks=316`, `mtc_tls_failures=0`, and `mtc_tls_first_failure=0`.
This is an offline result, separate from the later mode-9 TLS runs.
The next installed increment is [network mode 9](mtc-network-step.md).
