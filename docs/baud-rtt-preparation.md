# Runtime UART baud selection for the planned sweep

Mode-14 firmware starts at 115200 baud after reset. The bridge also opens at
115200, even when the measurement command requests `--baud 230400`, `460800`,
or `921600`. Before selecting a TLS campaign, the bridge sends a nonce-bound
baud request. The board acknowledges it at 115200, changes LPUART1 speed, and
repeats a confirmation at the requested speed until the bridge acknowledges
it. Only a subsequent mode-14 READY at that speed permits TLS selection.
The bridge stops the attempt if confirmation is missing. On a failed switch,
the board returns to 115200 after five seconds and the bridge after seven;
the failed attempt is ineligible for timing analysis.

The board retains the selected baud for every attempt in one campaign. After
campaign DONE, it restores 115200 before advertising the next READY. A reset
also starts the board at 115200. If the board is reset unexpectedly during a
fast campaign, the bridge treats sustained undecodable traffic as a transport
failure, returns to 115200, and rejects further selection until restarted.
The current attempt is invalid, even if a server process later exits normally.
The host cannot distinguish a silent board reset from a long computation
without incoming UART bytes; the attempt timeout then ends that campaign and
the next bridge starts at 115200. Supported runtime values are 115200, 230400, 460800,
and 921600 baud. The campaign JSON records requested and confirmed baud; each
completed attempt and result also records the confirmed value.

Negotiation runs in `wait_selection`, before `CAM_START`/`CAM_GO` and before the
first ClientHello. The host PCAP interval is ClientHello to client Finished.
The MCU `connect` timer starts at `LAB_EV_CONNECT_BEGIN` immediately before its
`wolfSSL_connect` loop, after `CAM_GO`; it also excludes baud negotiation.

The previously archived MTU/RTT ELF predates this protocol. Build and flash
the updated mode-14 firmware **once**, using a fresh isolated build directory
and the pinned public signature fixture material. Changing `--baud` between
campaigns then requires no further firmware rebuild or flash. The new firmware
and baud handshake still require a physical pilot on the board; offline tests
only verify the host control sequence.

## Physical gates before the sweep

1. Regress the new firmware at 115200 baud, MTU 1500, RTT 0: five warmups and
   100 measured ML-DSA-65 Standalone handshakes. Retain the PCAPs, firmware
   SHA-256, UART diagnostics, server bytes, and segment counts. The previous
   100 measured attempts (campaign `8320685742e946d2`) had a 1378.6405 ms
   ClientHello-to-client-Finished median and a 5.458 ms IQR. All 100 had
   exactly 13523 unique server TCP payload bytes, 11 server data segments,
   and zero retransmissions/overlaps. Predeclare an equivalence margin of
   ±5 ms for the difference of the two campaign medians. Resample the 100 old
   and 100 new eligible times independently with replacement, 20000 times
   using random seed `20261119`; form a two-sided 90% percentile
   bootstrap confidence interval for `median(new) - median(old)`. The timing
   gate passes only if the entire interval lies strictly within (-5, +5) ms.
   Require 100/100 eligible measured attempts, complete captures, zero UART
   faults, and the exact bytes/segments/retransmission counts above for every
   attempt. A failure remains in the record and fails this gate; it is not
   silently replaced. This checks comparability in one cell, not identity of
   the two firmware binaries or equivalence across every profile/condition.
2. Run five measured Standalone handshakes at each of 230400, 460800, and
   921600 baud, still MTU 1500/RTT 0. For each attempt require requested and
   confirmed baud to agree, a successful handshake, zero UART RX overflow,
   zero HAL error mask, and complete PCAP evidence. Keep failures as results.
   Falling handshake time tests the trend; a measured device throughput ceiling
   requires a timed known-byte receive interval, because TLS time also includes
   cryptography, framing, and scheduling. No plateau by 921600 gives a lower
   bound rather than an estimate of the ceiling.

## Staged RTT comparison

The network lab accepts configured RTT 0, 150, and 300 ms with MTU 1500 for
individual campaigns. The archived 18-cell MTU/RTT controller retains its
original 0/50/100 plan; it is not the baud-sweep controller. Run 30 measured
attempts per new cell, with warmups recorded separately:

1. All three profiles at 921600 baud, RTT 0 and 300: six cells.
2. All three profiles at 921600 baud, RTT 150: three more cells.
3. All three profiles at 460800 and 230400 baud, RTT 0 and 300: twelve more
   cells. The remaining six RTT-150 cells would complete the full 27-cell grid.

Compare the X.509 minus Standalone time gap at each RTT with the gap at RTT 0.
The proposed additional 150 ms at 921600/RTT 300 and near-zero change at
460800/RTT 300 are hypotheses, not established predictions: at MTU 1500 the
earlier capture showed that **both** profiles had server data left after the
first ten segments. Per-segment/ACK timelines must determine whether both
profiles wait for the next window at the faster baud. The 115200 observations
provide the existing slow-link reference.
