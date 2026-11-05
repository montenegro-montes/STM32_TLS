"""Read-only TLS energy audit for L1, L3 or L5.

Run from the STM32_TLS checkout with PYTHONPATH=host. It does not invoke the
board, Docker, a build, or the campaign runner.
"""
import csv
import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'host'))
from acquisition_analysis import analyze_acquisition
from analysis_operations import read_details, saved_adjustment
from phase_energy import phase_windows

OUT = ROOT / 'artifacts/analysis/derived/energy_offline'
CAPTURES = ROOT / 'artifacts/analysis/L3/captures'
PARENTS = ('certificate_processing_inclusive', 'certificate_verify_processing',
           'server_finished_processing', 'client_finished_build_send', 'mlkem_decaps')
CANDIDATES = ('hkdf', 'record_decrypt', 'tls_send_callback', 'tls_receive_callback')
KEYGEN = 'mlkem_keygen'
OPTIONAL_A = (('x25519_keygen','x25519_keygen'),)
# Each coarse message span is inclusive. Earlier categories are subtracted
# before its remaining energy is integrated and labeled.
OPTIONAL_B = (
    ('x25519_shared_secret','x25519_shared_secret'),
    ('server_hello_remaining','server_hello_processing'),
    ('encrypted_extensions_remaining','encrypted_extensions_processing'),
    ('client_hello_remaining','client_hello_build_send'),
    ('process_reply_remaining','process_reply'),
)


def merge(intervals):
    result = []
    for a, b in sorted(intervals):
        if a >= b:
            continue
        if result and a <= result[-1][1]:
            result[-1] = (result[-1][0], max(b, result[-1][1]))
        else:
            result.append((a, b))
    return result


def subtract(base, removed):
    out = []
    for a, b in base:
        cursor = a
        for x, y in removed:
            if y <= cursor or x >= b:
                continue
            if x > cursor:
                out.append((cursor, min(x, b)))
            cursor = max(cursor, y)
            if cursor >= b:
                break
        if cursor < b:
            out.append((cursor, b))
    return out


def clip(intervals, domain):
    return merge((max(a, domain[0]), min(b, domain[1])) for a, b in intervals)


def split_energy(path, rate, voltage, interval_map, expected_samples):
    """One sample pass; evaluate the linear-current antiderivative at all edges."""
    edges = sorted({t for intervals in interval_map.values() for ab in intervals for t in ab})
    if not edges:
        return {}, 0
    cumulative = {}
    k = 0
    charge = 0.0
    prev = None
    count = 0
    with path.open(newline='') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != ['record_id', 'time_s', 'current_a', 'voltage_reference_v']:
            raise ValueError('Unsupported current CSV columns')
        for row in reader:
            if int(row['record_id']) != count:
                raise ValueError('Sample gap or reordering')
            current = float(row['current_a'])
            if current < 0 or float(row['voltage_reference_v']) != voltage:
                raise ValueError('Invalid current or voltage reference')
            now = count / rate
            if abs(float(row['time_s']) - now) > max(1e-9, now * 1e-11):
                raise ValueError('Sample timestamp mismatch')
            if prev is not None:
                before, initial = prev
                dt = now - before
                while k < len(edges) and edges[k] <= now:
                    edge = edges[k]
                    if edge < before - 1e-12:
                        raise ValueError('Interval outside sample capture')
                    fraction = (edge - before) / dt
                    at_edge = initial + fraction * (current - initial)
                    cumulative[edge] = charge + (initial + at_edge) * (edge - before) / 2
                    k += 1
                charge += (initial + current) * dt / 2
            prev = (now, current)
            count += 1
    if count != expected_samples or k != len(edges):
        raise ValueError('Sample count or interval coverage mismatch')
    return {key: sum((cumulative[b] - cumulative[a]) * voltage for a, b in intervals)
            for key, intervals in interval_map.items()}, count


def write_csv(path, rows):
    if not rows:
        return
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        writer.writerows(rows)


def audit(level='L3', analysis_root=None, output_root=None):
    global OUT, CAPTURES
    if level not in ('L1','L3','L5'):
        raise ValueError('Unsupported level')
    analysis_root = Path(analysis_root) if analysis_root else ROOT / 'artifacts/analysis'
    output_root = Path(output_root) if output_root else ROOT / 'artifacts/analysis/derived'
    OUT = output_root / ('energy_offline_'+level.lower())
    CAPTURES = analysis_root / level / 'captures'
    OUT.mkdir(parents=True,exist_ok=True)
    calls, observations, inventory = [], [], []
    capture_files=sorted(CAPTURES.glob('*.csv'))
    if len(capture_files) not in (3,12,15):
        raise ValueError(f'{level}: expected 3, 12 or 15 baseline capture CSVs, found {len(capture_files)}')
    expected_measured = None
    for csv_path in capture_files:
        source_rows = list(csv.DictReader(csv_path.open()))
        selected = [r for r in source_rows if r['phase'] == 'measured' and
                    r['statistic_eligible'] == 'True']
        if expected_measured is None:
            expected_measured = len(selected)
        if len(selected) != expected_measured or expected_measured not in (30,100):
            raise ValueError(f'{csv_path.name}: expected a consistent 30 or 100 eligible measured attempts')
        campaign_id = selected[0]['campaign_id']
        record_path = ROOT / selected[0]['host_record']
        directory = record_path.parent
        campaign = json.loads((directory / 'campaign.json').read_text())
        metadata = json.loads((directory / 'power/capture.json').read_text())
        if campaign['campaign']['campaign_id'] != campaign_id or metadata['campaign_id'] != campaign_id:
            raise ValueError('Campaign/acquisition identity mismatch')
        if campaign['firmware_sha256'] != selected[0]['firmware_sha256']:
            raise ValueError('Firmware mismatch')
        if campaign['signature_profile'] != selected[0]['signature_profile']:
            raise ValueError('Signature profile mismatch')
        pcap = ROOT / selected[0]['pcap']
        first_record = json.loads(record_path.read_text())
        power = analyze_acquisition(first_record, record_path, pcap)
        if power['status'] != 'AVAILABLE':
            raise ValueError(f'{campaign_id}: {power.get("reason")}')
        adjustment = saved_adjustment(campaign, directory, metadata)
        if adjustment is None:
            raise ValueError('Archived calibration unavailable')
        interval_map = {}
        pending = []
        for row in selected:
            if row['campaign_id'] != campaign_id or row['firmware_sha256'] != campaign['firmware_sha256'] or row['signature_profile'] != campaign['signature_profile']:
                raise ValueError('Mixed campaign, firmware or signature in captures CSV')
            host_path = ROOT / row['host_record']
            record = json.loads(host_path.read_text())
            aid = row['attempt_id']
            if record['attempt_id'] != aid or record['campaign_id'] != campaign_id or record['campaign_phase'] != 'measured':
                raise ValueError('Host attempt association mismatch')
            matches = [r for r in campaign['results'] if r.get('attempt_id') == aid]
            if len(matches) != 1 or matches[0]['phase'] != 'measured' or not matches[0]['handshake_success']:
                raise ValueError('Campaign attempt association mismatch')
            record['client_metrics'] = read_details(record)
            if record['client_metrics']['status'] != 'AVAILABLE':
                raise ValueError('Detailed source metrics unavailable')
            raw, raw_missing = phase_windows(record, metadata, power['integrated_duration_s'])
            adjusted, adj_missing = phase_windows(record, metadata, power['integrated_duration_s'], adjustment)
            if set(raw) != set(adjusted):
                raise ValueError('Raw and adjusted interval sets differ')
            spans = record['client_metrics']['spans']
            by_op = defaultdict(list)
            for span in spans:
                name = span['operation'] + '@' + str(span['id']).zfill(4)
                by_op[span['operation']].append((name, span))
                a, b = raw.get(name, (None, None))
                if a is not None:
                    interval_map[(aid, 'raw', 'call', name)] = [(float(a), float(b))]
                a2, b2 = adjusted.get(name, (None, None))
                if a2 is not None:
                    interval_map[(aid, 'adjusted', 'call', name)] = [(float(a2), float(b2))]
                pending.append(dict(campaign_id=campaign_id, attempt_id=aid, kind='call',
                                    operation=span['operation'], span_id=span['id'], parent_id=span['parent_id'],
                                    mcu_start_tick_ms=span['start']['target_tick_ms'],
                                    mcu_start_cycle32=span['start']['target_cycle32'],
                                    mcu_end_tick_ms=span['end']['target_tick_ms'],
                                    mcu_end_cycle32=span['end']['target_cycle32'],
                                    duration_ns=span.get('duration_ns'), result=span.get('api_result'),
                                    raw_start_s=float(a) if a is not None else None,
                                    raw_end_s=float(b) if b is not None else None,
                                    adjusted_start_s=float(a2) if a2 is not None else None,
                                    adjusted_end_s=float(b2) if b2 is not None else None,
                                    raw_status='ESTIMATED' if a is not None else raw_missing.get(name,{}).get('status','UNAVAILABLE'),
                                    raw_reason=raw_missing.get(name,{}).get('reason'),
                                    adjusted_status='ESTIMATED' if a2 is not None else adj_missing.get(name,{}).get('status','UNAVAILABLE'),
                                    adjusted_reason=adj_missing.get(name,{}).get('reason')))
            for mapping_name, windows in (('raw', raw), ('adjusted', adjusted)):
                preparation = windows.get('pre_handshake_setup')
                if preparation is None:
                    raise ValueError(f'{aid}: pre-handshake setup is outside the sampled interval')
                pre_domain = tuple(map(float, preparation))
                interval_map[(aid, mapping_name, 'phase', 'pre_handshake_setup')] = [pre_domain]
                setup_name = 'ephemeral_setup@' + str(by_op['ephemeral_setup'][0][1]['id']).zfill(4)
                setup_window = windows.get(setup_name)
                if setup_window is None:
                    raise ValueError(f'{aid}: key-share preparation A is unavailable')
                setup_window = tuple(map(float, setup_window))
                if not pre_domain[0] <= setup_window[0] < setup_window[1] <= pre_domain[1]:
                    raise ValueError(f'{aid}: preparation A is not inside the pre-handshake interval')
                pre_segments = subtract([pre_domain], [setup_window])
                interval_map[(aid, mapping_name, 'phase', 'preparation_excluding_A')] = pre_segments
                pre_parts, pre_covered = {}, []
                def assign_pre(label, intervals):
                    nonlocal pre_covered
                    intervals = [tuple(map(float, ab)) for ab in intervals]
                    eligible = merge(piece for segment in pre_segments
                                     for piece in clip(intervals, segment))
                    part = subtract(eligible, pre_covered)
                    pre_parts[label] = part
                    pre_covered = merge(pre_covered + part)
                assign_pre('credential_load', [windows[name] for name in ('ca_load', 'authority_load')
                                               if name in windows])
                assign_pre('landmark_import', [windows['landmark_import']]
                           if 'landmark_import' in windows else [])
                assign_pre('x509_verify_outside_load',
                           [windows[name] for name, _ in by_op['x509_signature_hash_import_verify']
                            if name in windows])
                pre_parts['other_preparation'] = subtract(pre_segments, pre_covered)
                for label, segments in pre_parts.items():
                    interval_map[(aid, mapping_name, 'preparation', label)] = segments
                domains = {'A': windows.get('ephemeral_setup@' + str(by_op['ephemeral_setup'][0][1]['id']).zfill(4)),
                           'B': windows.get('tls_handshake')}
                if any(v is None for v in domains.values()):
                    raise ValueError('Missing A or B window')
                domains = {k: tuple(map(float, v)) for k,v in domains.items()}
                if domains['A'][1] > domains['B'][0]:
                    raise ValueError('A overlaps B')
                exclusive = {}
                for domain_name, domain in domains.items():
                    covered = []
                    labels = ([('mlkem_keygen', KEYGEN)] +
                              [(label,op) for label,op in OPTIONAL_A if by_op.get(op)]
                              if domain_name == 'A' else
                              [(name, name) for name in PARENTS + CANDIDATES] +
                              [(label,op) for label,op in OPTIONAL_B if by_op.get(op)])
                    for label, op in labels:
                        matching = [tuple(map(float, windows[name])) for name, _ in by_op[op] if name in windows]
                        if label == 'certificate_processing_inclusive' and not matching and 'certificate_processing_inclusive' in windows:
                            matching = [tuple(map(float, windows['certificate_processing_inclusive']))]
                        part = subtract(clip(matching, domain), covered)
                        exclusive[label] = part
                        covered = merge(covered + part)
                    exclusive['unattributed_'+domain_name] = subtract([domain], covered)
                    exclusive['total_'+domain_name] = [domain]
                for label, segments in exclusive.items():
                    interval_map[(aid, mapping_name, 'category', label)] = segments
                pending.append(dict(campaign_id=campaign_id, attempt_id=aid, kind='observation',
                                    mapping=mapping_name, categories=exclusive,
                                    preparation_categories=pre_parts,
                                    calls={op:len(by_op[op]) for op in (KEYGEN,)+PARENTS+CANDIDATES+
                                           tuple(op for _,op in OPTIONAL_A+OPTIONAL_B if by_op.get(op))},
                                    resolvable={op:sum(name in windows for name,_ in by_op[op])
                                                for op in (KEYGEN,)+PARENTS+CANDIDATES+
                                                tuple(op for _,op in OPTIONAL_A+OPTIONAL_B if by_op.get(op))}))
        power_file = Path(power['power_directory']) / 'current.csv'
        energies, count = split_energy(power_file, metadata['sample_rate_hz'],
                                       float(metadata['voltage_reference_v']), interval_map, metadata['samples'])
        expected = metadata['files']['current.csv']
        digest = hashlib.sha256()
        with power_file.open('rb') as stream:
            for block in iter(lambda: stream.read(1048576), b''):
                digest.update(block)
        if digest.hexdigest() != expected['sha256'] or power_file.stat().st_size != expected['bytes']:
            raise ValueError('Current CSV changed during audit')
        for item in pending:
            aid = item['attempt_id']
            if item['kind'] == 'call':
                name = item['operation'] + '@' + str(item['span_id']).zfill(4)
                item['raw_energy_j'] = energies.get((aid,'raw','call',name))
                item['adjusted_energy_estimated_j'] = energies.get((aid,'adjusted','call',name))
                calls.append(item)
            else:
                mapping = item['mapping']
                row = {k:item[k] for k in ('campaign_id','attempt_id','mapping')}
                for label, segments in item['categories'].items():
                    row[label+'_energy_j'] = energies[(aid,mapping,'category',label)]
                    row[label+'_duration_s'] = sum(b-a for a,b in segments)
                if abs(row['total_A_energy_j'] + row['total_B_energy_j'] -
                       sum(v for k,v in row.items() if k.endswith('_energy_j') and not k.startswith('total_'))) > 1e-8:
                    raise ValueError('Energy reconstruction exceeds 1e-8 J')
                preparation = interval_map[(aid,mapping,'phase','pre_handshake_setup')][0]
                row['pre_handshake_setup_energy_j'] = energies[(aid,mapping,'phase','pre_handshake_setup')]
                row['pre_handshake_setup_duration_s'] = preparation[1] - preparation[0]
                row['preparation_excluding_A_energy_j'] = energies[(aid,mapping,'phase','preparation_excluding_A')]
                row['preparation_excluding_A_duration_s'] = sum(
                    end-start for start,end in interval_map[(aid,mapping,'phase','preparation_excluding_A')])
                if abs(row['pre_handshake_setup_energy_j'] - row['total_A_energy_j'] -
                       row['preparation_excluding_A_energy_j']) > 1e-8:
                    raise ValueError('Pre-handshake total does not reconstruct after excluding A')
                for label, segments in item['preparation_categories'].items():
                    row['prep_'+label+'_energy_j'] = energies[(aid,mapping,'preparation',label)]
                    row['prep_'+label+'_duration_s'] = sum(end-start for start,end in segments)
                if abs(row['preparation_excluding_A_energy_j'] -
                       sum(row['prep_'+label+'_energy_j'] for label in item['preparation_categories'])) > 1e-8:
                    raise ValueError('Preparation excluding A does not reconstruct')
                for op, n in item['calls'].items():
                    row[op+'_calls'] = n
                    row[op+'_resolvable_calls'] = item['resolvable'][op]
                observations.append(row)
        inventory.append(dict(campaign_id=campaign_id, signature_profile=campaign['signature_profile'],
                              firmware_sha256=campaign['firmware_sha256'], eligible=len(selected),
                              samples=count, sample_rate_hz=metadata['sample_rate_hz'],
                              adjustment_sha256=adjustment['source_sha256'], capture_sha256=expected['sha256'],
                              power_status=power['status']))
        print(campaign_id, campaign['signature_profile'], flush=True)
    write_csv(OUT / 'calls.csv', calls)
    write_csv(OUT / 'observations.csv', observations)
    write_csv(OUT / 'inventory.csv', inventory)
    return observations


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--level',choices=('L1','L3','L5'),default='L3')
    parser.add_argument('--analysis-root',type=Path,default=ROOT/'artifacts/analysis')
    parser.add_argument('--output-root',type=Path,default=ROOT/'artifacts/analysis/derived')
    args=parser.parse_args()
    audit(args.level,args.analysis_root,args.output_root)
