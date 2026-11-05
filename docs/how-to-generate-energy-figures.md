# Generate L1, L3 and L5 energy figures

Run these commands from the STM32_TLS repository:

```bash
cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
```

The scripts are offline: they read saved measurements and create files. They do not build or flash firmware, start a server, or collect board measurements. The figure text and filenames are in English.

## 1. Check the inputs

For each level, the analysis directory must contain 3, 12 or 15 campaign capture CSVs, with 30 eligible measured handshakes per campaign. The default matrix has 36 campaigns (12 per level). The pipeline also accepts previously saved nine-campaign repetition or 45-campaign matrices when selected explicitly:

```text
artifacts/analysis/
  L1/captures/*-captures.csv
  L3/captures/*-captures.csv
  L5/captures/*-captures.csv
```

The plots require adjusted phase energy and successful 1,000-byte send and receive measurements in those CSVs. Keep new campaigns in a separate analysis directory so they cannot be mixed with the earlier firmware's captures. The scripts require one firmware hash and the expected profile/case set for the selected matrix. In the 15-campaign set, each post-quantum X.509 bar pools two independent 30-attempt campaigns; all other bars have 30 attempts.

The checkpoint-based launcher selects the newest complete 36-campaign matrix, prepares its capture CSVs and runs the detailed pipeline:

```bash
./bin/stm32-energy-images
```

This run also creates `pre_handshake_preparation_L1`,
`pre_handshake_preparation_L3`, and `pre_handshake_preparation_L5` in PNG,
SVG, and PDF. Each figure compares X.509, MTC standalone, and MTC landmark
at its level. The stacked bars integrate the STM32 current between `time_ready`
and `connect_begin` for each measured attempt. The bars include key-share setup
(the `ephemeral_setup` interval, including X25519 and ML-KEM key generation),
CA/authority loading, landmark import, X.509 verification outside loading,
and remaining setup as disjoint components. Their total matches
`stm32_phase_pre_handshake_setup_energy_adjusted_estimated_j` when that field
is available in the capture CSV; older captures use the same total from the
detailed energy audit. Nested call spans are counted only once. Labels show
total mean energy in mJ; error bars show the sample standard deviation. Companion
`pre_handshake_preparation_data_<level>.csv` files preserve component and total
values.
The figures require a newly built detailed audit, so do not pass
`--reuse-audit` when upgrading an older run.

To combine an existing 36-campaign baseline with a newly completed nine-campaign repetition matrix, identify both saved checkpoints explicitly:

```bash
./bin/stm32-energy-images \
  --matrix artifacts/matrix/<baseline-36>.json \
  --additional-pq-matrix artifacts/matrix/<new-pq-9>.json
```

The launcher checks matching firmware, credentials, measurement options and measurement sources before combining them. It preserves both original matrices and writes the figures under `host/images/`.

For the **detailed** breakdown, retain the original host JSON records and their metric fragments, PCAPs, `campaign.json`, `power/capture.json`, `power/current.csv`, `power/serial.raw`, `power/commands.jsonl`, and archived synchronization calibration. The `host_record` and `pcap` paths in the capture CSVs must resolve under this STM32_TLS checkout. Capture CSVs alone cannot reconstruct exclusive HKDF, record, callback, or message-processing energy.

## 2. Create figures from capture CSVs

For the CSVs currently in `artifacts/analysis/L1`, `L3`, and `L5`:

```bash
/usr/local/bin/python3 host/build_energy_figures.py --all --run-label csv-review
```

Use `--level L1`, `--level L3`, or `--level L5` instead of `--all` for one level. The plotter uses an existing detailed audit if it finds matching `energy_offline_<level>/observations.csv` next to its output directory. It checks the observation identities and B energy against the capture CSVs before using that audit.

For CSVs stored in a **new, separate** directory, provide both input and output paths. For example:

```bash
/usr/local/bin/python3 host/build_energy_figures.py \
  --all \
  --analysis-root artifacts/analysis/new-campaign/ \
  --output-root artifacts/analysis/new-campaign/derived/outputs/ \
  --run-label new-campaign
```

This command makes the main handshake/application figures and a separate image for each stage available directly from the captures. It does not create a new detailed audit or the pre-handshake preparation figure; use the full pipeline above for that figure.

## 3. Rebuild the detailed audit and all figures

Once the new campaign has all the raw files listed above, run:

```bash
python3 host/run_energy_pipeline.py \
  --all \
  --analysis-root artifacts/analysis/new-campaign/ \
  --output-root artifacts/analysis/new-campaign/derived/ \
  --plot-python /usr/local/bin/python3 \
  --run-label new-campaign
```

Replace `new-campaign` with your actual folder and a unique run label. If the new CSVs are instead in the default `artifacts/analysis/L1`, `L3`, and `L5` folders, omit `--analysis-root` and `--output-root`; the default derived output is `artifacts/analysis/derived/`.

The detailed audit reads each campaign's full current trace and may take several minutes. `--reuse-audit` skips that integration only when `observations.csv` already belongs to the **same** input campaign set; it still rebuilds summaries and images. Do not use it across different firmware or campaigns.

## 4. Find the images

With the default output root, the folders are:

```text
artifacts/analysis/derived/outputs/consumo-L1-1000B-<run-label>/
artifacts/analysis/derived/outputs/consumo-L3-1000B-<run-label>/
artifacts/analysis/derived/outputs/consumo-L5-1000B-<run-label>/
```

If you set `--output-root`, the `outputs/consumo-.../` folders appear inside that directory. Each component has `.png`, `.svg`, and `.pdf` versions. Each bar has its mean energy in mJ above it; error bars show the sample standard deviation. For example, in L3:

```text
component_certificate_processing_inclusive_L3.png
component_certificate_verify_processing_L3.png
component_mlkem_decaps_L3.png
component_server_finished_processing_L3.png
component_client_finished_build_send_L3.png
component_mlkem_keygen_L3.png
component_other_handshake_five_stage_L3.png
component_app_send_L3.png
component_app_receive_L3.png
```

A matching detailed audit also adds separate exclusive HKDF, record decryption, TLS send/receive callback, and unattributed-B images. New message-processing categories appear when the new firmware reports those spans. The folder also contains the combined TLS/application figures and `component_data_L3.csv` with the plotted means and sample standard deviations. Replace `L3` with `L1` or `L5` for those levels.

To list the PNG component images for an actual run label:

```bash
find artifacts/analysis/derived/outputs/consumo-L3-1000B-csv-review/ \
  -maxdepth 1 -name 'component_*.png' -print | sort
```

## Interpretation and common failures

Preparation A precedes the TLS connect interval B. The 1,000-byte application send and receive occur after B. A component's image shows that measured window; do not add inclusive parent and child figures together. The detailed audit subtracts earlier, overlapping child windows before plotting an exclusive category. Any remaining B energy stays labeled `unattributed_B`.

- `ModuleNotFoundError: matplotlib`: use `/usr/local/bin/python3` for `host/build_energy_figures.py`, or pass it with `--plot-python` to the pipeline.
- `expected 3, 12 or 15 capture CSVs` or `expected 30 eligible measured`: check the level folder and whether the campaign is complete.
- No detailed component figures: run the full pipeline with the original raw records and current samples, or point `--detailed-root` to a matching completed audit.
- An identity, firmware, hash, or energy mismatch: keep the campaign's CSV, host record, PCAP, and current trace together; do not combine files from different runs.

For the measurement and attribution rules, see [energy-offline-pipeline.md](energy-offline-pipeline.md) and [handshake-instrumentation.md](handshake-instrumentation.md).
