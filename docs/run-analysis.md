# Saved-run TLS, trace and acquisition analysis

The command is `bin/stm32-analyze`. It preserves existing TLS validation checks
and automatically includes available whole-acquisition power/energy estimates.
The agent has prepared source/tests but has not executed the analyzer or tests,
connected to hardware, run Docker or recomputed any real acquisition.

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
