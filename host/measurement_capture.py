"""Preserve an operator-exported power capture; never infer energy from UART time.

Optional normalized CSV columns: time_s,current_a,voltage_v,marker (0 or 1).
Only one complete low/high/low marker pulse is accepted. Device-native files
are always retained even when they cannot be interpreted.
"""
import csv
import hashlib
import math
from pathlib import Path
import shutil


def integrate_marker_csv(source):
    with source.open(newline='', encoding='utf-8-sig') as stream:
        reader = csv.DictReader(stream)
        if not {'time_s', 'current_a', 'voltage_v', 'marker'} <= set(reader.fieldnames or []):
            raise ValueError('CSV needs explicit SI columns time_s,current_a,voltage_v,marker')
        previous = None
        rises = falls = 0
        start = end = None
        energy = duration = 0.0
        peak_gap = 0.0
        samples = 0
        start_uncertainty = end_uncertainty = None
        for row in reader:
            t, current, voltage = (float(row[name]) for name in ('time_s', 'current_a', 'voltage_v'))
            marker = row['marker'].strip()
            if (not all(math.isfinite(v) for v in (t, current, voltage)) or
                    voltage < 0 or marker not in ('0', '1')):
                raise ValueError('Invalid power sample or marker value')
            sample = (t, current * voltage, int(marker))
            if previous is None:
                if sample[2]:
                    raise ValueError('Capture begins inside the marker interval')
            else:
                gap = t - previous[0]
                if gap <= 0:
                    raise ValueError('Sample times must increase strictly')
                if sample[2] > previous[2]:
                    rises += 1
                    start = t
                    start_uncertainty = gap
                if previous[2]:
                    energy += 0.5 * (previous[1] + sample[1]) * gap
                    duration += gap
                    peak_gap = max(peak_gap, gap)
                    samples += 1
                if sample[2] < previous[2]:
                    falls += 1
                    end = t
                    end_uncertainty = gap
            previous = sample
        if (rises != 1 or falls != 1 or previous is None or previous[2] or
                start is None or end is None or end <= start or not samples or
                not math.isfinite(energy)):
            raise ValueError('Exactly one complete marker pulse is required')
    return dict(energy_j=energy, duration_s=duration, mean_power_w=energy / duration,
                start_sample_time_s=start, end_sample_time_s=end,
                start_edge_uncertainty_s=start_uncertainty,
                end_edge_uncertainty_s=end_uncertainty, max_gap_s=peak_gap,
                integrated_intervals=samples, method='trapezoidal sampled power',
                scope='sampled physical GPIO pulse, including transport waits')


def preserve_capture(directory, source, marker_enabled, client_passed, trace_complete):
    source = Path(source).expanduser().resolve()
    if not source.is_file():
        raise ValueError('Power capture does not exist')
    destination = directory / ('power-raw' + source.suffix)
    with source.open('rb') as src, destination.open('xb') as dst:
        shutil.copyfileobj(src, dst)
    destination.chmod(0o600)
    digest = hashlib.sha256()
    with destination.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    record = dict(path=str(destination), source=str(source), bytes=destination.stat().st_size,
                  sha256=digest.hexdigest(), energy_j=None,
                  association='operator-selected capture for this attempt',
                  acquisition='external meter software; not controlled by this runner')
    if not (marker_enabled and client_passed and trace_complete):
        record['status'] = 'raw_preserved_only'
        record['reason'] = 'Energy needs a matching successful trace and a configured physical marker'
    else:
        try:
            record['integration'] = integrate_marker_csv(destination)
            record['energy_j'] = record['integration']['energy_j']
            record['status'] = 'integrated_marker_samples'
        except (OSError, ValueError, KeyError, UnicodeError, csv.Error) as exc:
            record['status'] = 'raw_preserved_only'
            record['reason'] = str(exc)
    return record
