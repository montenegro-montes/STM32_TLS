#!/usr/bin/env python3
"""Select one completed matrix, audit saved current traces, and draw its figures.

This runs only when invoked by the user. It never acquires measurements,
flashes firmware, or starts a TLS campaign.
"""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
LEVEL_PROFILES = {
    'L1': {'P-256/SHA-256', 'ML-DSA-44', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s'},
    'L3': {'P-384/SHA-384', 'ML-DSA-65', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHAKE-192s'},
    'L5': {'P-521/SHA-512', 'ML-DSA-87', 'SLH-DSA-SHA2-256s', 'SLH-DSA-SHAKE-256s'},
}
REQUIRED_ENERGY = (
    'stm32_phase_tls_handshake_energy_adjusted_estimated_j',
    'stm32_phase_application_send_1000_energy_adjusted_estimated_j',
    'stm32_phase_application_receive_1000_energy_adjusted_estimated_j',
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def level_for(signature):
    matches = [level for level, profiles in LEVEL_PROFILES.items() if signature in profiles]
    if len(matches) != 1:
        raise ValueError(f'Unknown or ambiguous signature profile: {signature}')
    return matches[0]


def completed_matrix(path):
    state = json.loads(path.read_text())
    slots = state.get('slots', [])
    kind = (state.get('context') or {}).get('matrix_selection')
    expected_count = {'pq-x509': 9, 'full-45': 45, None: 36,
                      'full-and-special': 48}.get(kind)
    if expected_count is None:
        raise ValueError(f'{path}: unknown matrix selection {kind}')
    if (state.get('status') != 'complete' or len(slots) != expected_count or
            any(slot.get('status') != 'complete' or not slot.get('campaign_id') for slot in slots)):
        raise ValueError(f'{path}: expected a complete {expected_count}-campaign matrix')
    if len({slot['campaign_id'] for slot in slots}) != expected_count:
        raise ValueError(f'{path}: duplicate campaign IDs')
    for level in LEVEL_PROFILES:
        selected = [slot for slot in slots if level_for(slot['signature']) == level]
        pq_profiles = {profile for profile in LEVEL_PROFILES[level]
                       if profile.startswith(('ML-DSA-', 'SLH-DSA-'))}
        expected = (set() if kind == 'pq-x509' else
                    {(profile, case, 1) for profile in LEVEL_PROFILES[level]
                     for case in ('x509', 'mtc-standalone', 'mtc-landmark')})
        if kind in ('pq-x509', 'full-45'):
            expected.update((profile, 'x509', 2) for profile in pq_profiles)
        if kind == 'full-and-special':
            expected.update(('ML-DSA-'+{'L1':'44','L3':'65','L5':'87'}[level], case, 1)
                            for case in ('mtc-landmark-expired','mtc-landmark-corrupted',
                                         'mtc-reconnect','mtc-coverage-reconnect'))
        actual = Counter((slot['signature'], slot['case'], slot.get('repetition', 1))
                         for slot in selected)
        if len(selected) != len(expected) or actual != Counter(expected):
            raise ValueError(f'{path}: {level} does not have the expected {len(expected)} configurations')
    return state


def latest_complete_matrix():
    candidates = []
    for path in (ROOT / 'artifacts/matrix').glob('matrix-*.json'):
        try:
            state = completed_matrix(path)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            continue
        if len(state['slots']) in (36,48):
            candidates.append((state.get('created_utc', ''), path.name, path, state))
    if not candidates:
        raise ValueError('No complete 36- or 48-campaign matrix checkpoint found; select one with --matrix')
    _, _, path, state = max(candidates)
    return path, state


def combine_matrices(base_path, base, pq_path, pq):
    if len(base['slots']) != 36 or len(pq['slots']) != 9:
        raise ValueError('Combining requires one original 36-campaign matrix and one 9-campaign PQ X.509 matrix')
    left, right = base['context'], pq['context']
    for field in ('firmware_sha256', 'image_id', 'signature_bundle',
                  'public_header_sha256', 'input_sha256', 'warmups',
                  'handshakes', 'forwarded_options'):
        if left.get(field) != right.get(field):
            raise ValueError(f'Cannot combine matrices: pinned {field} differs')
    analysis_only = {'campaign_matrix.py', 'generate_energy_images.py',
                     'run_energy_pipeline.py', 'build_energy_figures.py',
                     'energy_offline_l3.py', 'summarize_energy_offline_l3.py',
                     'energy_offline.py', 'summarize_energy_offline.py'}
    def measured_sources(context):
        return {name: digest for name, digest in context['source_sha256'].items()
                if not (name.startswith('host/') and
                        (Path(name).name in analysis_only or Path(name).name.startswith('test_')))
                and name != 'bin/stm32-campaign-matrix'}
    if measured_sources(left) != measured_sources(right):
        raise ValueError('Cannot combine matrices: measurement sources differ')
    ids = [slot['campaign_id'] for slot in base['slots'] + pq['slots']]
    if len(ids) != len(set(ids)):
        raise ValueError('Cannot combine matrices: campaign IDs overlap')
    print(f'Combining completed matrices: {base_path.name} + {pq_path.name}', flush=True)
    return {'slots': base['slots'] + pq['slots'], 'context': left}


def capture_rows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def valid_capture(path, slot, firmware, warmup_count, handshake_count):
    try:
        rows = capture_rows(path)
    except (OSError, UnicodeError, csv.Error):
        return False
    measured = [row for row in rows if row.get('phase') == 'measured']
    warmups = [row for row in rows if row.get('phase') == 'warmup']
    eligible = [row for row in measured if row.get('statistic_eligible') == 'True']
    if (len(rows) != warmup_count + handshake_count or len(warmups) != warmup_count or
            len(measured) != handshake_count or len(eligible) != handshake_count):
        return False
    if any(row.get('campaign_id') != slot['campaign_id'] or
           row.get('signature_profile') != slot['signature'] or
           row.get('case') != slot['case'] or
           row.get('group') != 'X25519MLKEM768' or
           row.get('firmware_sha256') != firmware or
           row.get('analysis_status') != 'PASS'
           for row in rows):
        return False
    return all(row.get('adjustment_status') == 'ESTIMATED' and
               row.get('phase_energy_status') == 'ESTIMATED' and
               row.get('stm32_op_application_send_bytes') == '1000' and
               row.get('stm32_op_application_receive_bytes') == '1000' and
               all(row.get(field) not in (None, '') for field in REQUIRED_ENERGY)
               for row in eligible)


def existing_capture(slot, firmware, run_root, warmups, handshakes):
    level = level_for(slot['signature'])
    frozen = run_root / 'inputs' / level / 'captures'
    frozen_matches = [path for path in frozen.glob('*.csv')
                      if valid_capture(path, slot, firmware, warmups, handshakes)]
    if len(frozen_matches) > 1:
        raise ValueError(f"Multiple frozen captures for {slot['campaign_id']}")
    if frozen_matches:
        return frozen_matches[0]
    if any(slot['campaign_id'] in path.name for path in frozen.glob('*.csv')):
        raise ValueError(f"Invalid frozen capture for {slot['campaign_id']}; refusing to replace it")

    analysis_root = ROOT / 'artifacts/analysis'
    matches = []
    for path in analysis_root.rglob(f"*{slot['campaign_id']}*-captures.csv"):
        if {'old', 'derived'} & set(path.relative_to(analysis_root).parts):
            continue
        if valid_capture(path, slot, firmware, warmups, handshakes):
            matches.append(path)
    if len({sha256(path) for path in matches}) > 1:
        raise ValueError(f"Conflicting valid capture CSVs for {slot['campaign_id']}")
    return matches[0] if matches else None


def analyze_missing(slot, firmware, run_root, warmups, handshakes):
    campaign_id = slot['campaign_id']
    directories = list((ROOT / 'artifacts/pcap').glob(f'campaign-{campaign_id}-*'))
    if len(directories) != 1:
        raise ValueError(f'{campaign_id}: expected one PCAP campaign directory')
    base = run_root / 'generated' / f'campaign-{campaign_id}.csv'
    base.parent.mkdir(parents=True, exist_ok=True)
    captures = base.with_name(base.stem + '-captures.csv')
    if captures.exists():
        if not valid_capture(captures, slot, firmware, warmups, handshakes):
            raise ValueError(f'{captures}: existing generated analysis is invalid')
        return captures
    print(f'Analyzing missing campaign {campaign_id}', flush=True)
    subprocess.run([str(ROOT / 'bin/stm32-analyze'), '--campaign-dir',
                    str(directories[0]), '--csv', str(base)], cwd=ROOT, check=True)
    if not valid_capture(captures, slot, firmware, warmups, handshakes):
        raise ValueError(f'{campaign_id}: analysis did not yield {handshakes} eligible measurements')
    return captures


def plot_python():
    candidates = [Path(sys.executable), Path.home() / 'anaconda3/bin/python',
                  Path('/usr/local/bin/python3'), Path('/opt/homebrew/bin/python3')]
    for candidate in dict.fromkeys(candidates):
        if candidate.is_file() and subprocess.run(
                [str(candidate), '-c', 'import matplotlib'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return candidate
    raise ValueError('No Python interpreter with matplotlib found')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matrix', type=Path,
                        help='Completed checkpoint; default is the newest complete 36- or 48-campaign matrix')
    parser.add_argument('--additional-pq-matrix', type=Path,
                        help='Combine --matrix (36 campaigns) with a completed 9-campaign PQ X.509 repetition matrix')
    args = parser.parse_args()
    if args.additional_pq_matrix and not args.matrix:
        parser.error('--additional-pq-matrix requires the original 36-campaign --matrix')
    if args.matrix:
        matrix = args.matrix.resolve()
        state = completed_matrix(matrix)
    else:
        matrix, state = latest_complete_matrix()
    checkpoints = [matrix]
    if args.additional_pq_matrix:
        pq_matrix = args.additional_pq_matrix.resolve()
        pq_state = completed_matrix(pq_matrix)
        state = combine_matrices(matrix, state, pq_matrix, pq_state)
        checkpoints.append(pq_matrix)
    firmware = state['context']['firmware_sha256']
    warmups = state['context']['warmups']
    handshakes = state['context']['handshakes']
    run_root = ROOT / 'host/images' / '--'.join(path.stem for path in checkpoints)
    run_root.mkdir(parents=True, exist_ok=True)
    selections = []
    for slot in state['slots']:
        level = level_for(slot['signature'])
        source = existing_capture(slot, firmware, run_root, warmups, handshakes)
        if source is None:
            source = analyze_missing(slot, firmware, run_root, warmups, handshakes)
        frozen_dir = run_root / 'inputs' / level / 'captures'
        destination = (source if source.parent == frozen_dir else
                       frozen_dir / f"campaign-{slot['campaign_id']}-captures.csv")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source != destination:
            if destination.exists():
                if sha256(destination) != sha256(source):
                    raise ValueError(f'{destination}: refusing to overwrite a different capture')
            else:
                with destination.open('xb') as stream:
                    stream.write(source.read_bytes())
        selection = dict(level=level, campaign_id=slot['campaign_id'],
                         signature_profile=slot['signature'], case=slot['case'],
                         capture_csv=str(destination.relative_to(run_root)),
                         capture_sha256=sha256(destination))
        if slot.get('repetition', 1) != 1:
            selection['repetition'] = slot['repetition']
        selections.append(selection)
    for level in LEVEL_PROFILES:
        files = list((run_root / 'inputs' / level / 'captures').glob('*.csv'))
        expected = sum(level_for(slot['signature']) == level for slot in state['slots'])
        if len(files) != expected:
            raise ValueError(f'{level}: expected {expected} selected capture CSVs, found {len(files)}')
    # Existing detailed plots compare the three baseline presentations. Keep
    # special ML-DSA transactions in a separate, explicitly labeled figure.
    baseline_root = run_root / 'inputs-baseline'
    for selection in selections:
        if selection['case'] not in ('x509', 'mtc-standalone', 'mtc-landmark'):
            continue
        source = run_root / selection['capture_csv']
        destination = (baseline_root / selection['level'] / 'captures' /
                       f"campaign-{selection['campaign_id']}-captures.csv")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            if sha256(destination) != sha256(source):
                raise ValueError(f'{destination}: refusing to overwrite a different capture')
        else:
            with destination.open('xb') as stream:
                stream.write(source.read_bytes())
    manifest = run_root / 'selection-manifest.json'
    if len(checkpoints) == 1:
        selection_data = dict(matrix_checkpoint=str(matrix.relative_to(ROOT)),
                              matrix_checkpoint_sha256=sha256(matrix),
                              firmware_sha256=firmware, campaigns=selections)
    else:
        selection_data = dict(matrix_checkpoints=[str(path.relative_to(ROOT)) for path in checkpoints],
                              matrix_checkpoint_sha256={str(path.relative_to(ROOT)): sha256(path)
                                                        for path in checkpoints},
                              firmware_sha256=firmware, campaigns=selections)
    if manifest.exists():
        if json.loads(manifest.read_text()) != selection_data:
            raise ValueError(f'{manifest}: saved selection differs; refusing to overwrite')
    else:
        manifest.write_text(json.dumps(selection_data, indent=2) + '\n')

    label = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    output_root = run_root / 'runs' / label
    python = plot_python()
    command = [sys.executable, str(ROOT / 'host/run_energy_pipeline.py'), '--all',
               '--analysis-root', str(baseline_root), '--output-root', str(output_root),
               '--plot-python', str(python), '--run-label', label]
    print('Auditing saved current traces and building detailed figures...', flush=True)
    subprocess.run(command, cwd=ROOT, check=True)
    if len(state['slots']) == 48:
        subprocess.run([str(python), str(ROOT / 'host/plot_mldsa_special_energy.py'),
                        '--analysis-root', str(run_root / 'inputs'),
                        '--output-root', str(output_root / 'outputs'),
                        '--handshakes', str(handshakes)], cwd=ROOT, check=True)
    figures = []
    for level in LEVEL_PROFILES:
        pdf = output_root / 'outputs' / f'consumo-{level}-1000B-{label}' / f'tls_plus_application_{level}_detailed.pdf'
        if not pdf.is_file():
            raise ValueError(f'Detailed figure was not produced: {pdf}')
        figures.append(str(pdf))
        if len(state['slots']) == 48:
            special = output_root / 'outputs' / 'mldsa-special' / f'mldsa_special_energy_{level}.pdf'
            if not special.is_file():
                raise ValueError(f'Special-case figure was not produced: {special}')
            figures.append(str(special))
    scripts = ('host/generate_energy_images.py', 'host/run_energy_pipeline.py',
               'host/energy_offline.py', 'host/summarize_energy_offline.py',
               'host/build_energy_figures.py', 'host/plot_mldsa_special_energy.py')
    (output_root / 'run-manifest.json').write_text(json.dumps({
        'selection_manifest_sha256': sha256(manifest),
        'analysis_scripts_sha256': {name: sha256(ROOT / name) for name in scripts},
        'command': command, 'detailed_pdfs': figures,
        'detailed_pdf_sha256': {path: sha256(Path(path)) for path in figures},
    }, indent=2) + '\n')
    print('\nDetailed figures:', *figures, sep='\n', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f'Energy figure generation stopped: {exc}')
