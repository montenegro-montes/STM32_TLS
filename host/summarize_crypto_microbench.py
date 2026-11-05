#!/usr/bin/env python3
"""Summarize isolated STM32 cryptographic bursts from measured energy windows.

Input energy must come from the meter and a verified MCU-to-meter alignment.
This tool does not estimate energy from DWT time or run any board operation.
"""
import argparse
import csv
import json
import math
from pathlib import Path
import statistics

FIELDS = ('run_id', 'firmware_sha256', 'primitive', 'variant', 'batch_id',
          'phase', 'calls', 'energy_j', 'duration_s', 'status')


def load_batches(path, accept_provisional=False):
    batches = {}
    with path.open(newline='') as stream:
        reader = csv.DictReader(stream)
        if not set(FIELDS).issubset(reader.fieldnames or []):
            raise ValueError('Missing required columns: ' + ', '.join(sorted(set(FIELDS)-set(reader.fieldnames or []))))
        for row in reader:
            identity = tuple(row[name].strip() for name in FIELDS[:5])
            phase = row['phase'].strip()
            if phase not in ('active', 'idle') or not all(identity):
                raise ValueError('Invalid batch identity or phase')
            key = identity + (phase,)
            if key in batches:
                raise ValueError('Duplicate batch: ' + repr(key))
            status = row['status'].strip()
            if status != 'PASS' and not (accept_provisional and status == 'PROVISIONAL'):
                raise ValueError('Non-PASS batch: ' + repr(key))
            try:
                calls = int(row['calls'])
                energy = float(row['energy_j'])
                duration = float(row['duration_s'])
            except (TypeError, ValueError) as exc:
                raise ValueError('Invalid numeric batch field: ' + repr(key)) from exc
            if ((phase == 'active' and calls <= 0) or (phase == 'idle' and calls != 0) or
                    not math.isfinite(energy) or energy < 0 or
                    not math.isfinite(duration) or duration <= 0):
                raise ValueError('Invalid calls, energy or duration: ' + repr(key))
            batches[key] = dict(calls=calls, energy_j=energy, duration_s=duration, status=status)
    if not batches:
        raise ValueError('No batches')
    return batches


def summarize(batches, min_calls=100, min_batches=10):
    groups = {}
    run_firmware = {}
    for key, value in batches.items():
        run, firmware, primitive, variant, batch, phase = key
        if run in run_firmware and run_firmware[run] != firmware:
            raise ValueError('Mixed firmware hashes in run ' + run)
        run_firmware[run] = firmware
        groups.setdefault((run, firmware, primitive, variant), {}).setdefault(batch, {})[phase] = value
    summary, per_batch = [], []
    for group, batch_map in sorted(groups.items()):
        if len(batch_map) < min_batches:
            raise ValueError(f'{group}: only {len(batch_map)} batches; need {min_batches}')
        baseline_presence = [pair.get('idle') is not None for pair in batch_map.values()]
        if any(baseline_presence) and not all(baseline_presence):
            raise ValueError(f'{group}: missing paired idle window')
        paired_idle = all(baseline_presence)
        statuses = {value.get('status', 'PASS') for pair in batch_map.values() for value in pair.values()}
        gross, dynamic, durations = [], [], []
        total_calls = total_energy = total_dynamic = total_duration = 0.0
        for batch_id, pair in sorted(batch_map.items()):
            if 'active' not in pair:
                raise ValueError(f'{group}: missing active window in batch {batch_id}')
            active = pair['active']
            calls = active['calls']
            gross_each = active['energy_j'] / calls
            duration_each = active['duration_s'] / calls
            idle_power = adjusted_each = None
            if paired_idle:
                idle = pair['idle']
                idle_power = idle['energy_j'] / idle['duration_s']
                adjusted_each = (active['energy_j']-idle_power*active['duration_s'])/calls
                dynamic.append(adjusted_each)
                total_dynamic += adjusted_each*calls
            gross.append(gross_each)
            durations.append(duration_each)
            total_calls += calls
            total_energy += active['energy_j']
            total_duration += active['duration_s']
            per_batch.append(dict(run_id=group[0], firmware_sha256=group[1],
                                  primitive=group[2], variant=group[3], batch_id=batch_id,
                                  calls=calls, gross_energy_per_call_j=gross_each,
                                  duration_per_call_s=duration_each,
                                  idle_power_w=idle_power,
                                  idle_adjusted_energy_per_call_j=adjusted_each))
        if total_calls < min_calls:
            raise ValueError(f'{group}: only {int(total_calls)} calls; need {min_calls}')
        summary.append(dict(run_id=group[0], firmware_sha256=group[1],
                            primitive=group[2], variant=group[3], batches=len(batch_map),
                            successful_calls=int(total_calls),
                            gross_mean_mj=1000*total_energy/total_calls,
                            gross_batch_sd_mj=1000*statistics.stdev(gross),
                            mean_duration_ms=1000*total_duration/total_calls,
                            idle_adjusted_mean_mj=1000*total_dynamic/total_calls if paired_idle else None,
                            idle_adjusted_batch_sd_mj=1000*statistics.stdev(dynamic) if paired_idle else None,
                            idle_control='paired' if paired_idle else 'unavailable',
                            alignment_status='PROVISIONAL' if 'PROVISIONAL' in statuses else 'VERIFIED'))
    return summary, per_batch


def write_csv(path, rows):
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('batches_csv', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--min-calls', type=int, default=100)
    parser.add_argument('--min-batches', type=int, default=10)
    parser.add_argument('--accept-provisional', action='store_true',
                        help='Summarize exploratory captures with unverified GPIO-to-meter alignment')
    args = parser.parse_args()
    if args.min_calls < 1 or args.min_batches < 2:
        parser.error('Need at least one call and two independent batches')
    summary, per_batch = summarize(load_batches(args.batches_csv, args.accept_provisional), args.min_calls, args.min_batches)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.output_dir/'primitive_summary.csv', summary)
    write_csv(args.output_dir/'primitive_batches.csv', per_batch)
    (args.output_dir/'primitive_summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(f'Summarized {len(summary)} primitive variants from {len(per_batch)} measured batches')


if __name__ == '__main__':
    main()
