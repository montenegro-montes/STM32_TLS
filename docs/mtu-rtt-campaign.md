# MTU and RTT campaign for ML-DSA TLS authentication

This is a separate, restartable mode-14 campaign. The minimum matrix has three
ML-DSA-65 credentials (Standalone, X.509, Landmark), MTU 1280/1500 bytes, and
configured RTT 0/50/100 ms: 18 conditions, each with five warmups and 100
measured attempts. `--extra-ml-dsa-87` adds X.509 and Standalone at all six
network conditions (12 more conditions). The KEX is held at X25519MLKEM768.
No failed attempt is replaced automatically.

## Network and measurement boundary

The board and UART bridge remain on the Mac. The bridge connects to a published
port on a Docker proxy. A second private Docker network carries proxy-to-server
TCP. Both endpoints on that network are set to the selected MTU, and Linux
`netem` adds half the configured RTT to each endpoint's egress. The ingress
network between the Mac and proxy is unshaped. The server container is reused
within one 105-attempt condition; each attempt starts a fresh TLS server process.
For each attempt, capture starts first, then the proxy establishes its TCP
connection to the server and reports `READY`. Only then does the campaign grant
board permission; the bridge sends the time/bootstrap frame after connecting to
the proxy. `proxy_readiness` in the attempt host record preserves this order.
The TLS interval therefore starts with the upstream TCP leg already established.
Campaigns acquired before this readiness protocol may include ClientHello
queuing during the proxy's upstream TCP connect; their RTT-dependent timing
cannot establish a server initial-window threshold without further controls.
The lab creates its own Docker networks and containers and removes them after
the condition. It never alters the Mac's network interfaces or global qdiscs.

The existing host loopback PCAP supplies the first ClientHello to client
Finished elapsed time. A second tcpdump in the server container's network
namespace records the actual proxy-to-server TCP packets. The analysis exports
one row per attempt and one row per server data segment through client Finished,
with absolute and first-server-relative packet time, TCP sequence and payload
length, IP length, repeated sequence bytes, and retransmission/overlap flag.
It also pairs each advancing cumulative client ACK with the latest original
server segment newly covered by that ACK. The resulting `ack_rtt_sample_ns`
is a data-to-ACK observation at this capture point; delayed ACKs, capture
placement and TCP scheduling can contribute to it. The segment count retains
short writes such as a 412-byte final segment in a server batch.
Warmups and failures remain in the attempts CSV; only successful measured rows
enter condition statistics. The configured RTT is a `netem` setting. Before
the first attempt in each condition, seven ICMP probes check the observed RTT;
their individual values and median are saved in `campaign.json`. This probe
checks the private Docker link, not the physical UART or application RTT.

At IPv4/TCP MSS 1460, ten initial segments can carry about 14.6 kB. At MTU
1280, MSS is about 1240 and the corresponding threshold is about 12.4 kB.
Thus a 13.4 kB Standalone flight can cross the threshold at MTU 1280. These
are estimates: the captured IP lengths, segment sequence space, TCP options,
offloads, and retransmissions determine what actually happened. Captured
server IP packets larger than the applied MTU invalidate the segment analysis.

## Prepare and run

Use the existing pinned mode-14 ELF and matching signature fixture bundle.
Build the dedicated tools image once, then record its immutable image ID.
The runner image must also be locally available and support ML-DSA-65 and the
three network credential profiles. These steps do not build or flash firmware.

```sh
docker build -f docker/Dockerfile.mtu-rtt -t stm32-mtu-rtt:local .
docker image inspect --format '{{.Id}}' stm32-mtu-rtt:local
docker image inspect --format '{{.Id}}' mt-tls-lab:local
./bin/stm32-mtu-rtt-campaign --dry-run
./bin/stm32-mtu-rtt-campaign --run \
  --elf /path/to/flashed/wolfSSL_TLS13.elf \
  --signature-fixtures artifacts/signature-fixtures \
  --image sha256:RUNNER_IMAGE_ID \
  --network-tools-image sha256:TOOLS_IMAGE_ID
```

The campaign writes a journal to `artifacts/mtu-rtt/matrix-*.json` before its
first attempt. After an interruption, use
`caffeinate -i ./bin/stm32-mtu-rtt-resume artifacts/mtu-rtt/matrix-....json`.
The resume helper takes the pinned inputs from the journal, keeps completed
conditions, retains an interrupted condition and its captures, backs up the
journal, and repeats that condition with a new campaign ID. It never merges a
partial condition into the 100 measured samples. If acquisition finished before
the interruption, it continues analysis of that condition. The helper checks
the pinned files and Docker images before changing the journal, and refuses to
run alongside an active matrix controller. For completed conditions, it also
backs up derived attempts CSVs before changing integral ACK medians such as
`56000.0` to the equivalent integer representation required by the pinned
runner's resume parser. Raw captures and keylogs remain untouched. Use
`./bin/stm32-mtu-rtt-stop-after-current artifacts/mtu-rtt/matrix-....json`
in a second terminal to stop at a condition boundary. It pauses only the
controller process, lets the active condition finish, then ends the controller
before another condition starts. The completed acquisition remains in the
journal as `running` until the resume helper finishes its CSV analysis. If the
watcher catches the controller during CSV analysis, the resume helper retains
any CSV already written and recomputes the analysis from the saved captures.
If the watcher is interrupted before the condition ends, it resumes the controller.
Use
`--new-matrix` on the original
controller only to start another independent run. Each completed condition has `CAMPAIGN_ID-attempts.csv` and
`CAMPAIGN_ID-segments.csv` beside the journal; the matrix summary is
`MATRIX_NAME-summary.csv`. The attempts CSV keeps the host loopback
ClientHello-to-Finished time and the separate server-link time. Raw PCAPs, keylogs, host
records, and the source campaign remain in their existing `artifacts/pcap/`
and `artifacts/measurement/` directories. A server-link capture with drops or
an IP packet larger than its MTU stops analysis; the raw evidence is kept.

The Mac must have the existing `tcpdump`/`tshark` access for the normal host
capture. Docker Desktop must allow the lab's private bridge networks,
`NET_ADMIN` in dedicated containers, and `NET_RAW` for the server-side
tcpdump. The network tools image is pinned by its immutable ID. The initial
offline checks alone did not establish live Docker, board, or packet-path
behavior; the completed 2026-11-19 matrix and its saved captures provide the
runtime evidence for that specific build and laboratory configuration.

## Optional rate-limited link pilot

For a serialization-only rate experiment, `--network-down-kbps 26
--network-up-kbps 62` paces the proxy's application writes toward the board
and server respectively, in 1200-byte chunks. Each interval includes a 52-byte
IPv4/TCP header estimate. Keep the board UART at `--baud 115200` and RTT at 0.
The proxy-to-server Docker link remains unshaped and is captured separately.
The `*-proxy-client-link.pcap` is captured on the proxy's client-facing
interface, after the proxy's paced send, and supplies the downlink arrival
timeline. The host loopback PCAP is another observation of that same TCP leg.
The campaign records configured rates, the pacing rule, both capture paths,
and measured ICMP RTT of the unshaped proxy-to-server leg. The ICMP probe does
not measure the paced proxy-to-board leg.

This is a controlled byte-serialization experiment, not a full Cat-NB1 TCP
emulation: the server sends to the proxy before the proxy forwards its flight,
so server-side congestion-window and ACK feedback differ from a real slow
link. The comparison to `8 × TLS bytes / rate` is approximate because the
pacer includes estimated packet headers and scheduling overhead. A 15.7 kB
flight at 26 kbit/s gives about 4.8 seconds before those additions.

The earlier `netem rate` pilot (`campaign-731863598a724ecb`) showed paired
packets and 0.93-second gaps. The TBF pilot (`campaign-51b8163bf4534ef6`)
paced full packets about 0.46 seconds apart but emitted three spurious TCP
retransmissions per attempt. FQ was unavailable in this Docker Linux
(`campaign-6c1ccffe452c495b`, zero attempts). These pilots are retained as
diagnostics, not included in the proposed nine-condition comparison.

Rebuild `docker/Dockerfile.mtu-rtt` and pin the new image ID. Run five ML-DSA-65
X.509 attempts at MTU 1500, RTT 0 and the target rates. Verify in the client
link capture that packets are paced, TLS bytes and timing are plausible, and
there are no retransmissions or capture drops before starting the nine
30-attempt conditions.

## Firmware used by the completed 2026-11-19 matrix

Matrix journal `artifacts/mtu-rtt/matrix-20261119T102040Z-e726c3.json` pins
`artifacts/signature-build-20261119T093156Z-abba9f/Release/wolfSSL_TLS13.elf`
with SHA-256 `14e90df072a9931b5a97c515599ab011159773a916dd50ac15c4808d9b6f1f37`.
The user reported successful STM32CubeProgrammer SWD download verification and
reset before the measurements. A local firmware archive with build and matrix
provenance is at `artifacts/firmware-archive/mtu-rtt-ml-dsa-65-build-20261119T093156Z-abba9f.tar.gz`
(SHA-256 `d2761199a62c1f5177ec600dab44685e7d7d0ed07caf8d014611aece4a94cdbe`).
The `artifacts/` tree is intentionally excluded from Git, including this binary
archive and all captures and credential bundles.
