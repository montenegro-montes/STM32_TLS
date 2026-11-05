# Rebuilding detailed energy plots from future campaign measurements

For step-by-step commands and output filenames, see [how-to-generate-energy-figures.md](how-to-generate-energy-figures.md).

The pipeline is offline. Run the scripts from this STM32_TLS checkout; by default they write derived files under the ignored `artifacts/analysis/derived/` directory, or to a separate `--output-root`. It does not build firmware, start Docker, connect TLS, flash, or use the board.

## Input set

For each of L1, L3 and L5, provide 3, 12 or 15 campaign `*-captures.csv` files under `ANALYSIS_ROOT/<level>/captures/`, with 30 eligible measured attempts in each campaign. The script associates rows by `campaign_id` and `attempt_id` and checks the firmware and signature profile. The CSV paths to `host_record` and `pcap` must still resolve in the STM32_TLS checkout used by the script.

**Capture CSVs alone are enough for the five-stage plus residual plot and the 1000-byte application plot. They are not enough for the detailed split.** To rebuild the detailed split, keep each referenced `*-host.json` with the original metric fragments, `campaign.json`, `power/capture.json`, `power/current.csv`, `power/serial.raw`, `power/commands.jsonl`, archived `sync-calibration.json`, and PCAP. The offline audit revalidates acquisition and file hashes, the selected archived fit, metric fragments, and attempt association. It integrates exclusive intervals over the original current samples; it cannot recover them from per-operation means.

The current pipeline accepts the 3, 12 or 15-campaign per-level cohorts with the same metric protocol. Metric IDs 36–44 are decoded by the updated `host/client_metrics.py`. If firmware adds new metric kinds, update `host/client_metrics.py` before analyzing those captures. Keep a new experiment's analysis CSVs in a separate `ANALYSIS_ROOT` so they are not mixed with older campaigns.

## Run

On this machine, `/usr/local/bin/python3` has Matplotlib. The audit and summary use the default `python3` and need no plotting package.

```bash
python3 /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS/host/run_energy_pipeline.py \
  --all \
  --analysis-root /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS/artifacts/analysis \
  --output-root /private/tmp/energy-run-01 \
  --plot-python /usr/local/bin/python3 \
  --run-label run-01
```

Replace `--all` with `--level L1`, `--level L3`, or `--level L5` to run one level. The audit reads the entire current CSV for each campaign and can take several minutes. `--reuse-audit` regenerates summaries and plots from an already completed `observations.csv`; it still rechecks all PCAP hashes and attempt indexes.

For the five-stage and application plots **without** a detailed audit, run:

```bash
/usr/local/bin/python3 /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS/host/build_energy_figures.py \
  --all \
  --analysis-root /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS/artifacts/analysis \
  --output-root /private/tmp/energy-plots-01 \
  --run-label run-01
```

The plotter adds the detailed figure automatically when it finds `energy_offline_<level>/observations.csv` under `--detailed-root` (the parent of `--output-root` by default). For a different audit location, set `--detailed-root` to the directory containing those audit folders.

## Output and interpretation

For each level, `energy_offline_<level>/` contains the verified inventory, per-call table, per-observation exclusive energies, paired configuration statistics, and a short report. `outputs/consumo-<level>-1000B-<label>/` contains PNG, SVG, PDF and figure data CSV files. Each measured component also has a separate `component_<name>_<level>` image in all three formats and `component_data_<level>.csv` with its means and sample standard deviations. The capture-only set includes key-share preparation, ML-KEM key generation, other preparation, Certificate, CertificateVerify, Server Finished, Client Finished, ML-KEM decapsulation, the five-stage handshake complement, and each 1000-byte application direction. When a detailed offline audit is present, separate figures also show its exclusive HKDF, record, TLS callback, and new message-processing categories plus the remaining unattributed B energy. The dark line on each stacked plot is the end of handshake window B; the upper send/receive portions are later application windows. The displayed height adds separate windows and is not a continuous integral. The TLS receive callback is inclusive; it is not a pure network-wait measurement.
