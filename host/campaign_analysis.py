"""Aggregate saved campaign PCAP analyses without rerunning TLS or instrument capture."""
import csv
import json
import os
from pathlib import Path
import re
import statistics
import tempfile

from acquisition_analysis import analyze_acquisition
from analysis_operations import read_details, operation_report, phase_reports, flatten_operations

ATTEMPT = re.compile(r'^campaign-([0-9a-f]{16})(?:-(?:x509|mtcStandalone|mtcLandmark|mtcLandmarkUnavailable|mtcLandmarkExpired|mtcLandmarkCorrupted|mtcReconnect|mtcCoverageReconnect)-[A-Za-z0-9_-]+)?-(warmup|measured)-[0-9]{4}$')
CAPTURE_BASE = ('campaign_id', 'attempt_id', 'phase', 'index', 'case', 'group',
                'scenario', 'pcap', 'keylog', 'host_record', 'analysis_status', 'error',
                'scenario_passed', 'handshake_success', 'statistic_eligible', 'signature_profile','x509_depth','x509_omit_intermediate',
                'operation_status','operation_reason','phase_energy_status','adjustment_status',
                'phase_energy_reason','adjustment_reason',
                'firmware_sha256','core_clock_hz')
STAT_BASE = ('row_type', 'campaign_id', 'metric', 'sample_count', 'mean', 'median',
             'min', 'max', 'sample_stdev', 'p95', 'campaign_attempts',
             'campaign_warmups', 'campaign_measured', 'campaign_eligible',
             'campaign_acquisition_status', 'campaign_acquisition_energy_j','signature_profile','x509_depth','x509_omit_intermediate',
             'case','group','scenario','firmware_sha256')


def display_path(path, root):
    """Show paths within this checkout from artifacts/ instead of an absolute prefix."""
    try:
        return str(Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(root))))
    except ValueError:
        return str(path)


def metric_values(result, campaign_result):
    """Flatten only measurements with explicit units; missing remains empty."""
    values = {}
    if result.get('local_landmark_result_code') is not None:
        values['stm32_local_landmark_result_code'] = result['local_landmark_result_code']
    for direction, packet in result['packets'].items():
        for name, value in packet.items():
            values[f'pcap_{direction}_{name}'] = value
    reconnect = result.get('reconnect')
    timing_prefix = 'pcap_successful_attempt_' if reconnect else 'pcap_'
    for name, value in result['timing']['intervals_ns'].items():
        values[timing_prefix + name + '_ns'] = value
    if reconnect:
        values['pcap_reconnect_client_hello_to_finished_ns'] = reconnect[
            'client_hello_to_successful_finished_ns']
        for name, value in reconnect['first_timing']['intervals_ns'].items():
            values['pcap_first_attempt_' + name + '_ns'] = value
        for label, packets in (('first_attempt', reconnect['first_packets']),
                               ('successful_attempt', reconnect['successful_packets'])):
            for direction, packet in packets.items():
                for name, value in packet.items():
                    values['pcap_' + label + '_' + direction + '_' + name] = value
    for name, value in (result.get('target_timing') or {}).get('intervals', {}).items():
        values['stm32_' + name + '_tick_ms'] = value['target_tick_ms']
        values['stm32_' + name + '_cycle_ns'] = value['target_cycle_elapsed_ns']
    certificate = result['certificate']
    for name in ('count', 'leaf_der_bytes', 'chain_der_bytes'):
        values['certificate_' + name] = certificate[name]
    for message in result['handshake_messages']:
        label = re.sub(r'[^a-z0-9]+', '_', message['type'].lower()).strip('_')
        prefix = f"tls_{'successful_attempt_' if reconnect else ''}{message['direction']}_{label}"
        for name in ('body_bytes', 'message_bytes'):
            value = message[name]
            if value is not None:
                key = prefix + '_' + name
                values[key] = values.get(key, 0) + value
    if reconnect:
        for message in reconnect['first_handshake_messages']:
            label = re.sub(r'[^a-z0-9]+', '_', message['type'].lower()).strip('_')
            prefix = f"tls_first_attempt_{message['direction']}_{label}"
            for name in ('body_bytes', 'message_bytes'):
                if message[name] is not None:
                    key = prefix + '_' + name
                    values[key] = values.get(key, 0) + message[name]
    if campaign_result:
        values['stm32_campaign_connect_duration_ms'] = campaign_result.get('duration_ms')
        values['stm32_campaign_connect_cycle_estimate_ms'] = campaign_result.get('duration_cycle_estimate_ms')
    return values


def percentile95(samples):
    ordered = sorted(samples)
    offset = (len(ordered) - 1) * 0.95
    lower = int(offset)
    return ordered[lower] + (ordered[min(lower + 1, len(ordered) - 1)] - ordered[lower]) * (offset - lower)


def summarize_campaign(campaign_id, attempts, power):
    eligible = [row for row in attempts if row['statistic_eligible'] is True]
    shared = dict(campaign_id=campaign_id, campaign_attempts=len(attempts),
                  campaign_warmups=sum(row['phase'] == 'warmup' for row in attempts),
                  campaign_measured=sum(row['phase'] == 'measured' for row in attempts),
                  campaign_eligible=len(eligible))
    campaign_row = dict(shared, row_type='campaign',
                        campaign_acquisition_status=power['status'],
                        campaign_acquisition_energy_j=(power.get('acquisition_energy_j')
                                                       if power['status'] == 'AVAILABLE' else None))
    names = sorted({key for row in eligible for key in row['_metrics']})
    output = [campaign_row]
    for name in names:
        samples = [row['_metrics'][name] for row in eligible
                   if isinstance(row['_metrics'].get(name), (int, float))
                   and not isinstance(row['_metrics'].get(name), bool)]
        if not samples:
            continue
        output.append(dict(shared, row_type='statistic', metric=name, sample_count=len(samples),
                           mean=statistics.mean(samples), median=statistics.median(samples),
                           min=min(samples), max=max(samples),
                           sample_stdev=statistics.stdev(samples) if len(samples) > 1 else None,
                           p95=percentile95(samples)))
    if len(output) == 1:
        output.append(dict(shared, row_type='statistic', metric='no_eligible_measurements', sample_count=0))
    return output


def output_paths(base):
    base = Path(base)
    suffix = base.suffix or '.csv'
    stem = base.stem if base.suffix else base.name
    return (base.with_name(stem + '-captures' + suffix),
            base.with_name(stem + '-statistics' + suffix))


def descriptive_report_base(base, campaigns):
    """Label automatic reports without changing campaign association IDs."""
    labels = []
    modes = {'x509': 'x509', 'mtc-standalone': 'mtcStandalone',
             'mtc-landmark': 'mtcLandmark',
             'mtc-landmark-unavailable': 'mtcLandmarkUnavailable',
             'mtc-reconnect': 'mtcReconnect',
             'mtc-coverage-reconnect': 'mtcCoverageReconnect',
             'mtc-landmark-expired': 'mtcLandmarkExpired',
             'mtc-landmark-corrupted': 'mtcLandmarkCorrupted'}
    for row in campaigns:
        parts = (modes.get(row.get('case'), 'unknownMode'),
                 row.get('group') or 'unknownKEM',
                 row.get('signature_profile') or 'unknownSignature')
        labels.append('-'.join(re.sub(r'[^A-Za-z0-9_-]+', '-', part).strip('-')
                               for part in parts))
    labels = sorted(set(labels))
    label = labels[0] if len(labels) == 1 else 'mixedConfigurations'
    base = Path(base)
    prefix, stamp, unique = base.stem.rsplit('-', 2)
    if prefix.endswith('-' + label):
        return base
    return base.with_name(f'{prefix}-{label}-{stamp}-{unique}{base.suffix}')


def analyze_campaign_folder(folder, output, analyze_one, fixtures=None, *, descriptive_name=False):
    from tls_pcap_analyzer import ROOT, resolve_record_path
    folder = Path(folder)
    captures_path, statistics_path = output_paths(output)
    if captures_path == statistics_path:
        raise ValueError('Capture and statistics CSV paths must differ')
    if not folder.is_dir():
        raise SystemExit('Campaign folder does not exist: ' + str(folder))
    pcaps = sorted(path for path in folder.rglob('*.pcap') if ATTEMPT.fullmatch(path.stem))
    if not pcaps:
        raise SystemExit('No campaign PCAPs found under ' + str(folder))
    attempts = []
    power_inputs = {}
    campaign_inputs = {}
    for pcap in pcaps:
        match = ATTEMPT.fullmatch(pcap.stem)
        campaign_id, phase = match.group(1, 2)
        keylog = pcap.with_suffix('.keylog')
        row = dict(row_type='attempt', campaign_id=campaign_id, attempt_id=pcap.stem,
                   phase=phase, pcap=display_path(pcap, ROOT),
                   keylog=display_path(keylog, ROOT), analysis_status='ERROR',
                   statistic_eligible=False, _metrics={})
        try:
            record_path = resolve_record_path(pcap, None)
            if record_path is None:
                raise ValueError('Matching host record is missing')
            record = json.loads(record_path.read_text())
            record=dict(record,client_metrics=read_details(record))
            row['host_record'] = display_path(record_path, ROOT)
            if record.get('attempt_id') != pcap.stem or record.get('campaign_id') != campaign_id or record.get('campaign_phase') != phase:
                raise ValueError('Host record campaign/attempt/phase differs from PCAP')
            campaign_path = record_path.parent / 'campaign.json'
            campaign = json.loads(campaign_path.read_text())
            if campaign.get('kind') != 'tls-campaign' or campaign.get('campaign', {}).get('campaign_id') != campaign_id:
                raise ValueError('Parent campaign identity differs from host record')
            results = [item for item in campaign.get('results', []) if item.get('attempt_id') == pcap.stem]
            if len(results) != 1 or results[0].get('phase') != phase or results[0].get('index') != record.get('campaign_index'):
                raise ValueError('Campaign result is missing or ambiguous for this attempt')
            measured = results[0]
            for label in ('signature_profile','x509_depth','x509_omit_intermediate'):
                if label in measured and label in campaign and measured[label]!=campaign[label]:
                    raise ValueError('Attempt '+label+' differs from parent campaign')
                if label in record and label in campaign and record[label]!=campaign[label]:
                    raise ValueError('Host record '+label+' differs from parent campaign')
            row.update(signature_profile=campaign.get('signature_profile') or
                       record.get('signature_profile') or (record.get('signature_preparation') or {}).get('signature'),
                       x509_depth=campaign.get('x509_depth'),
                       x509_omit_intermediate=campaign.get('x509_omit_intermediate'),
                       firmware_sha256=campaign.get('firmware_sha256'),
                       core_clock_hz=(record.get('client_verdict') or {}).get('core_clock_hz'))
            row.update(index=measured['index'], scenario_passed=measured.get('scenario_passed'),
                       handshake_success=measured.get('handshake_success'))
            row['_record']=record
            row['_operations']=record['client_metrics']
            row.update(operation_status=record['client_metrics']['status'],
                       operation_reason=record['client_metrics'].get('reason'))
            if not keylog.is_file():
                raise ValueError('Matching TLS key log is missing')
            argv = [str(pcap), str(keylog)]
            if fixtures:
                argv += ['--fixtures', str(fixtures)]
            result = analyze_one(argv, return_result=True)
            row.update(case=result['case'], group=result['group'], scenario=result['scenario'],
                       analysis_status=result['status'], _metrics=metric_values(result, measured))
            failed_checks = [check for check in result.get('checks', []) if check.get('status') == 'FAIL']
            if failed_checks:
                row['error'] = '; '.join(str(check.get('name', 'Unnamed check')) + ': ' +
                                        str(check.get('detail', 'No detail available'))
                                        for check in failed_checks)
            row['statistic_eligible'] = (phase == 'measured' and result['status'] == 'PASS' and
                                         measured.get('scenario_passed') is True and
                                         measured.get('handshake_success') is True and
                                         result['scenario'] == 'valid')
            if campaign_id not in power_inputs:
                power_inputs[campaign_id] = (record, record_path, pcap)
                campaign_inputs[campaign_id] = (campaign,record_path.parent)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            row['error'] = str(exc)
        attempts.append(row)
    by_campaign = {}
    for row in attempts:
        by_campaign.setdefault(row['campaign_id'], []).append(row)
    stats = []
    for campaign_id, rows in sorted(by_campaign.items()):
        if campaign_id in power_inputs:
            power = analyze_acquisition(*power_inputs[campaign_id])
        else:
            power = {'status': 'UNAVAILABLE'}
        campaign,directory=campaign_inputs.get(campaign_id,(None,None))
        candidates={row['attempt_id']:row['_record'] for row in rows
                    if row['analysis_status']=='PASS' and '_record' in row}
        energy=phase_reports(candidates,power,campaign,directory)
        for row in rows:
            operations=operation_report(row.get('_operations') or dict(status='NOT_INSTRUMENTED',spans=[]),
                                        energy.get(row['attempt_id']))
            row['_metrics'].update(flatten_operations(operations))
            row['phase_energy_status']=energy.get(row['attempt_id'],{}).get('status','UNAVAILABLE')
            row['adjustment_status']=energy.get(row['attempt_id'],{}).get('adjustment_status','UNAVAILABLE')
            row['phase_energy_reason']=energy.get(row['attempt_id'],{}).get('reason')
            row['adjustment_reason']=energy.get(row['attempt_id'],{}).get('adjustment_reason')
        stats.extend(summarize_campaign(campaign_id, rows, power))
        depths={(r.get('x509_depth'),r.get('x509_omit_intermediate')) for r in rows
                if r.get('x509_depth') is not None}
        if not depths:depths={(None,None)}
        if len(depths)!=1:raise ValueError('Mixed X.509 depths within one campaign')
        depth,omitted=next(iter(depths))
        signatures={r['signature_profile'] for r in rows if r.get('signature_profile') is not None}
        if len(signatures)>1:raise ValueError('Mixed authentication signatures within one campaign')
        signature=next(iter(signatures),None)
        configurations={(r.get('case'),r.get('group'),r.get('scenario')) for r in rows if r.get('case')}
        if len(configurations)>1:raise ValueError('Mixed TLS cases/groups/scenarios within one campaign')
        case,group,scenario=next(iter(configurations),(None,None,None))
        firmwares={r['firmware_sha256'] for r in rows if r.get('firmware_sha256')}
        if len(firmwares)>1:raise ValueError('Mixed firmware identities within one campaign')
        for item in stats:
            if item.get('campaign_id')==campaign_id:
                item.update(signature_profile=signature,x509_depth=depth,x509_omit_intermediate=omitted,
                            case=case,group=group,scenario=scenario,firmware_sha256=next(iter(firmwares),None))
    if descriptive_name:
        output = descriptive_report_base(output, [row for row in stats if row['row_type'] == 'campaign'])
        captures_path, statistics_path = output_paths(output)
    metric_names = sorted({name for row in attempts for name in row['_metrics']})
    reports = ((captures_path, CAPTURE_BASE + tuple(metric_names),
                [dict(row, **row['_metrics']) for row in attempts]),
               (statistics_path, STAT_BASE, stats))
    for destination, _, _ in reports:
        if destination.exists():
            raise FileExistsError(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_files = []
    published = []
    try:
        for destination, fields, rows in reports:
            with tempfile.NamedTemporaryFile('w', newline='', dir=destination.parent,
                                             prefix='.stm32-analysis-', suffix='.csv',
                                             delete=False) as stream:
                temporary = Path(stream.name)
                temporary_files.append(temporary)
                writer = csv.DictWriter(stream, fields, extrasaction='ignore')
                writer.writeheader()
                writer.writerows(rows)
        for (destination, _, _), temporary in zip(reports, temporary_files):
            os.link(temporary, destination)  # Refuse to overwrite an existing report.
            published.append(destination)
    except BaseException:
        for destination in published:
            destination.unlink()
        raise
    finally:
        for temporary in temporary_files:
            temporary.unlink(missing_ok=True)
    failed = sum(row['analysis_status'] != 'PASS' for row in attempts)
    print(f'Wrote {captures_path} and {statistics_path}: {len(attempts)} attempts, '
          f'{len(by_campaign)} campaigns, '
          f'{sum(row["row_type"] == "statistic" for row in stats)} statistic rows; '
          f'{failed} attempts without TLS PASS')
    return 1 if failed else 0
