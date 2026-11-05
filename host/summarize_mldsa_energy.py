#!/usr/bin/env python3
"""Print ML-DSA phase energy from saved L1/L3/L5 statistics CSVs.

Only reads existing analysis files. No firmware, meter, TLS, or PCAP analysis runs.
"""
import argparse
import csv
from decimal import Decimal, InvalidOperation
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEVELS = {'L1': 'ML-DSA-44', 'L3': 'ML-DSA-65', 'L5': 'ML-DSA-87'}
METRICS = {
    'stm32_phase_tls_handshake_energy_adjusted_estimated_j': 'TLS handshake (mJ)',
    'stm32_phase_pre_handshake_setup_energy_adjusted_estimated_j': 'Pre-handshake setup (mJ)',
}
CASES = ('x509', 'mtc-landmark', 'mtc-standalone',
         'mtc-landmark-expired', 'mtc-landmark-corrupted',
         'mtc-reconnect', 'mtc-coverage-reconnect')


def latest_analysis():
    candidates = [path for path in (ROOT / 'artifacts' / 'analysis').glob('matrix-*')
                  if path.is_dir() and any(path.glob('L*/*-statistics.csv'))]
    if not candidates:
        raise ValueError('No matrix statistics found; pass --analysis-dir DIRECTORY')
    return max(candidates, key=lambda path: path.stat().st_mtime_ns)


def read_values(directory):
    values = {}
    for level, signature in LEVELS.items():
        for path in sorted((directory / level).glob('*-statistics.csv')):
            with path.open(newline='') as source:
                reader = csv.DictReader(source)
                required = {'row_type', 'campaign_id', 'signature_profile', 'case',
                            'metric', 'sample_count', 'mean', 'sample_stdev'}
                if not required.issubset(reader.fieldnames or ()):
                    raise ValueError(f'{path}: missing required statistics columns')
                for row in reader:
                    if row['row_type'] != 'statistic' or row['signature_profile'] != signature:
                        continue
                    metric = row['metric']
                    if metric not in METRICS:
                        continue
                    case = row['case']
                    if case not in CASES:
                        raise ValueError(f'{path}: unexpected ML-DSA case {case!r}')
                    key = (level, case, metric)
                    if key in values:
                        raise ValueError(f'{path}: duplicate {level} / {case} / {metric}')
                    try:
                        mean = Decimal(row['mean']) * 1000
                        stdev = Decimal(row['sample_stdev']) * 1000
                        count = int(row['sample_count'])
                    except (InvalidOperation, ValueError) as exc:
                        raise ValueError(f'{path}: invalid mean, sample_stdev or sample_count') from exc
                    if not mean.is_finite() or not stdev.is_finite() or mean < 0 or stdev < 0 or count < 2:
                        raise ValueError(f'{path}: invalid phase-energy statistic')
                    values[key] = (mean, stdev, count, row['campaign_id'])
    return values


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--analysis-dir', type=Path,
                        help='matrix analysis directory containing L1/L3/L5 (default: newest)')
    parser.add_argument('--decimals', type=int, default=3,
                        help='decimal places in the mJ table (default: 3)')
    args = parser.parse_args(argv)
    if not 0 <= args.decimals <= 12:
        parser.error('--decimals must be between 0 and 12')
    directory = args.analysis_dir.expanduser().resolve() if args.analysis_dir else latest_analysis()
    if not directory.is_dir():
        parser.error('Analysis directory does not exist: ' + str(directory))
    values = read_values(directory)
    if not values:
        parser.error('No ML-DSA statistics for the requested metrics under ' + str(directory))
    print('Source: ' + str(directory))
    print('| Level | Signature | Case | TLS handshake (mJ) | Pre-handshake setup (mJ) | n |')
    print('| --- | --- | --- | ---: | ---: | ---: |')
    missing = []
    names = tuple(METRICS)
    for level, signature in LEVELS.items():
        for case in CASES:
            entries = [values.get((level, case, metric)) for metric in names]
            if any(item is None for item in entries):
                missing.append((level, case))
                continue
            if entries[0][2] != entries[1][2] or entries[0][3] != entries[1][3]:
                raise ValueError(f'{level} / {case}: metrics differ in sample count or campaign ID')
            formatted = [f'{mean:.{args.decimals}f} ± {stdev:.{args.decimals}f}'
                         for mean, stdev, _, _ in entries]
            print(f'| {level} | {signature} | {case} | {formatted[0]} | {formatted[1]} | {entries[0][2]} |')
    if missing:
        print('Missing/incomplete ML-DSA cases: ' + ', '.join(
            f'{level}/{case}' for level, case in missing))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
