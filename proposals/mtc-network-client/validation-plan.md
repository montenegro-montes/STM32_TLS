# Pending manual network validation

These are checks to perform after integration, not recorded results. First run
mode 8 and classical/hybrid regressions through the existing wrappers. Preserve
all currently pending tests and their ELF identities.

| Check | Required observation |
| --- | --- |
| P-256 standalone positive | Actual MTC selection, signer mask 3, native CertificateVerify/Finished, exact group, encrypted response, closure and cleanup |
| Hybrid standalone positive | Same checks with only SecP256r1MLKEM768 selected; no classical fallback |
| Wrong local server key | Host preflight rejects before bridge/server startup |
| Modified public fixture/header | Host preflight rejects changed hashes; target never trusts a hash obtained from its peer |
| Clock before/after fixture window | Host preflight and target authority/credential checks reject; no historical clock fallback |
| Wrong expected DNS | Target credential path rejects and application/PASS flags remain zero |
| Altered required cosignature | Target rejects the credential, preserving adapter/native error evidence |
| Classical X.509 server fallback | A bound MTC connection rejects absent/mismatched authority selection or MTC credential marker |
| Group mismatch | TLS fails or numeric group check rejects; never mark the requested hybrid successful from an advertisement |
| Board reset before confirmation | New boot must be observed after server readiness before permission is issued |
| Unexpected reset after permission | Host invalidates attempt; no next server is authorized automatically |
| No reset / delayed confirmation | Host attempt expires; target may remain in the inherited bootstrap wait until reset |
| Transport removal / UART overflow | Failure and cleanup recorded; no stale PASS or binding survives |
| Ctrl-C / cancellation | Only launcher-owned server/bridge stopped; host records no client verdict |
| Second fresh invocation | New SSL object, binding, boot ID and host attempt; no PSK/resumption or state carry-over |

## Additional controls requiring dedicated server/test support

A genuine negative CertificateVerify test must reach that message with an
otherwise valid credential/transcript and fail its signature. A genuine
negative Finished test must reach Finished and fail its verification. Ordinary
socket closure or arbitrary encrypted-record corruption is not either test:
record corruption can fail AEAD before those operations.

The existing s_server runner is not claimed to implement these injections.
Dedicated server instrumentation or focused native transcript tests still need
to be prepared. Do not claim native negative-control coverage from positive
handshake state flags, an EOF, or an offline key-import test.

Fragmentation, HelloRetryRequest, record boundaries, multiple-run cleanup,
maximum stack/heap/flash, actual phase timing and energy acquisition are also
unvalidated. No campaign is authorized or executed by this document.

## Return path

Before integration, this whole package is inert: leaving it under proposals
keeps the active firmware and menu unchanged. After integration, save the exact
pre-integration files and any new build/flash configuration. Selecting mode 8
reruns its offline contract but does not undo previously installed source files
or the existing wrappers. Restore only the new network files/main delta if a
source rollback is needed; preserve all earlier work and IDE settings.
