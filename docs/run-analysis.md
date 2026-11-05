# Saved-run TLS, trace and acquisition analysis

## Detailed operation analysis

The existing commands now also read the detailed RAM-span extension:

```sh
./bin/stm32-analyze artifacts/pcap/campaign-ID/campaign-ID-measured-0001.pcap artifacts/pcap/campaign-ID/campaign-ID-measured-0001.keylog --json artifacts/analysis/attempt.json
./bin/stm32-analyze --campaign-dir artifacts/pcap/campaign-ID --csv artifacts/analysis/campaign-ID.csv
```

For campaign analysis, `--csv` is optional:

```sh
./bin/stm32-analyze --campaign-dir artifacts/pcap/campaign-ID
```

Without it, both CSV reports are saved under `artifacts/analysis/`, with the
input folder name, UTC timestamp and a unique suffix. Their paths are printed
when analysis finishes. An explicit `--csv BASE` still selects the output names.

Replace ID with the saved campaign identifier. This is offline analysis only;
no firmware build/flash, UART access, credential generation or new acquisition
is performed. Public certificate decoding and chain verification use short-lived,
network-disabled Docker containers with the recorded campaign image. Docker
Desktop and that local image are required; local OpenSSL is not used. Identical
public inputs reuse cached results during one analysis invocation. No image is
pulled automatically and no host directories or private keys are mounted. Existing reports, captures and campaign files
are not overwritten; choose a new JSON/CSV destination for another report.

For one attempt, the text shows phase energy and operation calls, elapsed ms,
attributable bytes, raw mJ and separately adjusted estimated mJ. JSON preserves
the individual `operations.spans`, including parent IDs, certificate positions,
algorithms, raw results, validity and resolution/unavailability reasons.
Counter snapshots have no execution duration or energy. Old firmware reports
NOT_INSTRUMENTED instead of invented zero-cost operations. Legacy PING/PONG and
the newer 1000-byte exchange are both supported. Legacy aliases stay in JSON;
the text displays the post-connect checks interval only once.

Source UART fragments are revalidated and reassembled, including exact attempt,
boot/session IDs, indices, types and parent containment. The analyzer does not
trust a previously generated operation-metrics CSV as raw evidence. For older
persistent Docker campaigns it recovers the prepared signature bundle even
when `docker exec` has no mount flags; existing public-file/manifest pins still
apply. It refuses to guess a missing D=3/4 chain sidecar.

The captures CSV remains one row per attempt, retaining warmups and errors.
It adds operation/energy/adjustment statuses and reasons, firmware/clock, whole
TLS-connection callback bytes, separate physical UART bytes, and columns such
as `stm32_op_ecdhe_keygen_duration_ns`, `stm32_op_certificate_verify_processing_calls`,
`stm32_op_signature_verify_api_energy_j`, and
`stm32_op_signature_verify_api_energy_adjusted_estimated_j`.
Coarse energy columns use `stm32_phase_NAME_energy_estimated_j` (and a separate
adjusted suffix). Numeric source times remain integer ns; empty cells mean
missing/not applicable, not zero. Signature, D, TLS case/group and firmware
remain associated with the campaign; incompatible configurations are rejected.

The statistics CSV keeps measured, valid, accepted handshakes with analyzer
PASS only. Calls of one operation are summed within a connection only when
their windows are disjoint; nested/overlapping calls have null aggregate
duration/energy while individual spans remain in JSON. Never sum different
operation categories or their parent phases. A shared whole-campaign current
total appears only once in the campaign statistics row, never in a selected
handshake field or as a per-operation value.

All selected windows in a campaign reuse verified current samples, with one
integration pass per raw/adjusted mapping rather than per PCAP. Capture
metadata, sample hashes, origin/clock association and sample resolution are
checked. Short/gapped/out-of-range windows retain null energy. The archived
calibration SHA-256, coefficients and meter/clock/voltage/rate must agree with
the saved campaign. Today's latest calibration is not substituted. An invalid
adjustment leaves adjusted energy unavailable while raw estimates can remain
available. This checks the archived provisional fit and its identity; it does
not refit or physically recalibrate the instrument. Incomplete/manual current
captures remain unavailable in this offline analyzer.

The supply voltage is the configured VOUT reference, not simultaneous sampled
voltage. Neither PCAP timing nor callback duration is exclusive MCU crypto or
physical UART time. The existing handshake-instrumentation document describes
the source boundaries and hardware limitations.

Offline regression checks:

Recorded outcomes are in [analyzer-operation-validation.json](analyzer-operation-validation.json):
66 focused tests passed; an existing campaign reanalyzed as 11 TLS PASS captures,
one warmup retained and ten measured samples eligible. Its raw/adjusted mean
handshake energy estimates were reproduced. Those older captures correctly
report NOT_INSTRUMENTED for new operation spans. New-format behavior is tested
with synthetic fixtures; a new firmware board capture remains pending.

```sh
cd host
python3 -m unittest test_analysis_operations test_campaign_analysis test_client_metrics test_acquisition_analysis test_tls_pcap_analyzer test_phase_energy test_signature_setup test_campaigns
```

The command is `bin/stm32-analyze`. It preserves existing TLS validation checks
and automatically includes available whole-acquisition power/energy estimates.
Offline tests and saved-capture analysis have run; no live hardware or
instrument acquisition was used for that historical validation. The subsequent
Docker certificate-verification change remains pending operator validation. Updated GPIO-origin
campaigns can additionally provide [estimated phase energy](signature-campaigns.md).

## Manual commands

From the repository root with the existing analysis environment active, enable
the new launcher's executable bit once:

```sh
chmod +x ./bin/stm32-analyze
```

Analyze TLS/PCAP evidence and the matching target report as before:

```sh
./bin/stm32-analyze artifacts/pcap/YOUR_ATTEMPT.pcap artifacts/pcap/YOUR_ATTEMPT.keylog
```

Whole-acquisition current/power/energy estimates are included automatically.
To save the analysis report as JSON:

```sh
./bin/stm32-analyze artifacts/pcap/YOUR_ATTEMPT.pcap artifacts/pcap/YOUR_ATTEMPT.keylog --json artifacts/analysis/YOUR_ATTEMPT.json
```

For the operator's retained completed acquisition, the command is:

```sh
./bin/stm32-analyze artifacts/pcap/measure-20261023T104341Z-f309a2-a0001.pcap artifacts/pcap/measure-20261023T104341Z-f309a2-a0001.keylog
```

`python3 ./bin/stm32-analyze ...` also works without changing file permissions.
No firmware changes, TLS rerun, live serial access or acquisition are performed
by this offline command. Existing tshark/OpenSSL dependencies still apply to
TLS analysis; no new scientific Python package is required for energy.

## Association and integrity

The analyzer finds the exact-attempt `*-host.json` under `artifacts/measurement`
or the older `menu`, `x509-network` and `mtc-network` locations. The record supplies
TLS configuration, fixture selection and the STM32 self-report. It also pins
the PCAP identity and the recorded power acquisition metadata/file hashes.

The analyzer reads `capture.json`, `current.csv`, `serial.raw` and
`commands.jsonl` from the recorded directory beside the host record: normally
`power/`, or `power-software-fallback/` after an unsuccessful GPIO probe. It requires:

- The host attempt identifier and PCAP SHA-256 to match the selected capture.
- The direct STLINK-V3PWR ASCII backend, a completed acquisition, an end marker,
  no recorded acquisition error and zero missing samples.
- Agreement between capture metadata and its copy in the host-attempt record.
- Matching size/SHA-256 for CSV, raw protocol and command log.
- Contiguous record IDs from zero, consistent sample times/rate and voltage
  reference, finite nonnegative current, and the recorded sample count.

No filename-based guesses about profile or missing values are substituted for
these checks. A `--no-meter` run does not have energy data. Power-control-only
logs and external-export formats are not accepted for this integration.

For relocated evidence, `--record PATH` selects the matching host record and
`--power-dir PATH` selects the directory containing the preserved power
files. The same identity/metadata checks still apply; an unrelated acquisition
cannot be attached merely by selecting its directory.

## Quantities and boundaries

The CSV has `record_id,time_s,current_a,voltage_reference_v`. Sample intervals
come from record IDs and the configured rate; rounded CSV timestamps are checked
for consistency. Trapezoidal integration runs from the first to the last sample:

```text
dt = 1 / sample_rate_hz
energy = V_reference * sum((I[k-1] + I[k]) / 2 * dt)
duration = (sample_count - 1) * dt
```

The output contains sample count/rate, integrated duration in seconds, configured
reference voltage in volts, time-weighted mean and sampled peak current in mA,
mean power in mW and whole-acquisition energy in mJ. JSON stores SI values in
fields ending `_s`, `_v`, `_a`, `_w` and `_j`, together with source identities and
integration method. The arithmetic sample mean is retained separately in JSON.

The nominal sample coverage `N / rate` is also retained in JSON, but is not used
to extend integration beyond first-to-last sample. No values are invented at
the edges, no gaps are interpolated, and no idle baseline is subtracted.
The configured VOUT reference is not sampled voltage. Instrument calibration,
clock accuracy, bandwidth and voltage accuracy remain separate validation tasks.

Default output is **whole software-triggered acquisition energy**, including
activity before/after TLS. Without a physical origin, TLS/phase energy stays
unavailable regardless of client PASS.

Optional [GPIO synchronization](optional-gpio-sync.md) adds explicitly estimated
phase windows after association, trace, clock-consistency and sample-coverage
checks. The nominal origin is the first sample at the pre-TLS GPIO edge;
trigger offset, code latency and clock drift are uncalibrated. MCU cycle
offsets and linear sample interpolation determine windows. Phases shorter
than two sample intervals are unavailable; nested/inclusive phases do not sum.
At 10 ksample/s, 100 us is resolution, not established absolute accuracy.

Whole-capture energy remains available if detailed alignment is rejected.
JSON distinguishes `tls_alignment_status` (`estimated` or `unavailable`) from
TLS evidence status. GPIO and software whole captures include different setup
intervals; do not compare them as identical TLS windows.
PCAP, MCU and meter clocks remain distinct.

## Status and evidence preservation

TLS checks and client verdicts remain unchanged. Power data are a separate
`power` object in JSON and a separate output block. `tls_status` retains the TLS
analysis status. If energy is unavailable, the power section reports
`UNAVAILABLE` with its reason and no published energy value. Missing energy
does not change TLS status or exit code. Exit codes retain the TLS behavior:
0 for completed analysis without failed checks, 1 for failed TLS checks and
2 for an unavailable TLS analysis. No energy flag is needed.

Raw samples, host records, capture metadata and firmware evidence are not
modified. Only `--json` writes a requested analysis report. Output is an estimate
for the supplied evidence; `PASS` is not proof of instrument calibration or an
independent measurement of STM32 cryptographic execution.

Prepared operator checks, not executed by the agent:

```sh
python3 -m unittest discover -s host -p 'test_acquisition_analysis.py'
python3 -m unittest discover -s host -p 'test_tls_pcap_analyzer.py'
python3 -m unittest discover -s host -p 'test_phase_energy.py'
```

## Consecutive campaigns

Campaign summaries are in `artifacts/measurement/campaign-ID/campaign.json` and
`attempts.csv`. Warmups and errors are retained; only successful measured full
handshakes enter statistics. The existing analyzer can still inspect individual
phase-named PCAP/keylog pairs in `artifacts/pcap/campaign-ID/` with their host
records. When the host attempt has no individual `power_capture`, the analyzer
looks for its parent `campaign.json`. It validates campaign identity, unique
attempt membership/index/phase, the PCAP hash, capture metadata and raw-file
hashes before integrating the shared current stream. Complete automatic captures
remain available in the JSON report, including warmups, pauses and setup.
The per-attempt text output omits this shared campaign total because it is
not the energy of an individual handshake.
Missing/incomplete/manual captures or mismatches remain UNAVAILABLE.
When a preserved campaign GPIO origin, compatible MCU clocks and verified
samples are available, the analyzer estimates per-attempt phase energy from
that same current stream. It preserves raw mapping and the campaign's selected
archived offset/scale adjustment separately. These are provisional estimates,
not independently validated absolute alignment. Without the required origin,
trace or sample coverage, phase/operation energy remains null with a reason.
See [campaign boundaries](tls-campaigns.md).

## Analyze a campaign folder into two CSV files

Use `--campaign-dir` with a directory containing one or more `campaign-<id>`
PCAP subdirectories. The search is recursive; only campaign-named `.pcap` files
are selected. Each must have a same-stem `.keylog` and a matching host record and
campaign result. The existing single-PCAP TLS checks are reused. This is offline
analysis; it does not start TLS, Docker, serial access or power acquisition.

```sh
./bin/stm32-analyze --campaign-dir artifacts/pcap --csv artifacts/analysis/campaign-analysis.csv
```

The command writes `campaign-analysis-captures.csv` and
`campaign-analysis-statistics.csv` beside the specified base path. The captures
CSV has one row per PCAP with TLS status, packet and certificate sizes, handshake
message sizes, host PCAP timing in nanoseconds, STM32 trace intervals, and the
campaign's self-reported MCU connect-loop duration in milliseconds. Paths inside
the checkout start at `artifacts/`. Warmups and errors stay visible.

The statistics CSV has one `campaign` row per campaign for attempt counts and
validated whole-campaign acquisition energy when available. Its `statistic` rows
have one row per metric and campaign, with sample count, mean, median, minimum,
maximum, sample standard deviation and interpolated 95th percentile. Only
measured full handshakes with accepted TLS, scenario PASS and analyzer PASS
contribute. Missing values remain empty; a measured zero stays zero. Inclusive
STM32 phases are reported separately and are never added together. Campaign
energy is never treated as a per-handshake value. Existing output paths are
refused to preserve earlier reports. The command returns nonzero when a capture
could not receive TLS PASS; the captures CSV records every discovered attempt
and the reason for each analysis error.
