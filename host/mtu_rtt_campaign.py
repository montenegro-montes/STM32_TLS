"""Restartable 3 x 2 x 3 MTU/RTT timing matrix, using mode-14 TLS campaigns."""
import argparse
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import uuid

from pcap_layout import campaign_label, campaign_name
from prepare_run import atomic_text
from mtu_rtt_segments import analyze, handshake_duration_ns, FIELDS as SEGMENT_FIELDS
from tls_pcap_analyzer import extract, keylog_randoms

ROOT = Path(__file__).resolve().parents[1]
CASES = ((12, 'mtc-standalone'), (11, 'x509'), (13, 'mtc-landmark'))
CAPTURE_FIELDS = ('signature','case','scenario_choice','mtu_bytes','configured_rtt_ms',
                  'campaign_id','attempt_id','phase','scenario_passed','handshake_success',
                  'analysis_status','analysis_error','client_hello_to_client_finished_ns',
                  'server_link_handshake_ns',
                  'server_segments','server_retransmissions_or_overlaps',
                  'server_retransmitted_or_overlapping_bytes',
                  'server_tcp_payload_unique_bytes','server_data_ack_median_ns',
                  'server_link_pcap')
SUMMARY_FIELDS = ('signature','case','mtu_bytes','configured_rtt_ms','attempts',
                  'measured_successes','measured_failures','eligible_samples',
                  'handshake_median_ns','handshake_mean_ns','server_segments_median',
                  'server_tcp_payload_unique_bytes_median','server_data_ack_median_ns',
                  'server_retransmissions_total')


def plan(extra=False):
    entries = [('ML-DSA-65', choice, case, mtu, rtt)
               for choice, case in CASES for mtu in (1280, 1500) for rtt in (0, 50, 100)]
    if extra:
        entries += [('ML-DSA-87', choice, case, mtu, rtt)
                    for choice, case in CASES[:2] for mtu in (1280, 1500) for rtt in (0, 50, 100)]
    return entries


def save(path, state):
    state['updated_utc'] = datetime.now(timezone.utc).isoformat()
    atomic_text(path, json.dumps(state, indent=2) + '\n')


def artifacts(slot):
    label = campaign_label(slot['case'], 'X25519MLKEM768', slot['signature'])
    name = campaign_name(slot['campaign_id'], label)
    return (ROOT/'artifacts/measurement'/name, ROOT/'artifacts/pcap'/name)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def capture_rows(slot, expected_attempts=105):
    measurement, pcaps = artifacts(slot)
    campaign = json.loads((measurement/'campaign.json').read_text())
    if (campaign.get('status') != 'complete' or
            campaign.get('network_condition', {}).get('mtu_bytes') != slot['mtu_bytes'] or
            campaign.get('network_condition', {}).get('configured_rtt_ms') != slot['configured_rtt_ms'] or
            campaign.get('signature_profile') != slot['signature'] or
            campaign.get('campaign', {}).get('choice') != slot['scenario_choice'] or
            len(campaign.get('results', [])) != expected_attempts):
        raise ValueError('Campaign output does not match this complete network condition')
    captures, segments = [], []
    for attempt in campaign['results']:
        attempt_id = attempt['attempt_id']
        base = dict(signature=slot['signature'], case=slot['case'],
                    scenario_choice=slot['scenario_choice'], mtu_bytes=slot['mtu_bytes'],
                    configured_rtt_ms=slot['configured_rtt_ms'], campaign_id=slot['campaign_id'],
                    attempt_id=attempt_id, phase=attempt['phase'],
                    scenario_passed=attempt['scenario_passed'],
                    handshake_success=attempt['handshake_success'],
                    server_link_pcap='')
        if attempt['scenario_passed'] and attempt['handshake_success']:
            try:
                sidecar = measurement/'server-link'/(attempt_id+'-server-link.pcap')
                sidecar_status = sidecar.with_suffix('.json')
                host_pcap = pcaps/(attempt_id+'.pcap')
                keylog = pcaps/(attempt_id+'.keylog')
                if not sidecar.is_file() or not host_pcap.is_file() or not keylog.is_file():
                    raise ValueError('Host/server-link PCAP or keylog missing')
                if not sidecar_status.is_file():
                    raise ValueError('Server-link capture status missing')
                capture_status = json.loads(sidecar_status.read_text())
                if not capture_status.get('complete') or capture_status.get('kernel_drops') != 0:
                    raise ValueError('Server-link capture incomplete or dropped packets')
                host_record = json.loads((measurement/(attempt_id+'-host.json')).read_text())
                if (host_record.get('pcap') or {}).get('complete') is not True:
                    raise ValueError('Host loopback capture incomplete')
                segment_list, server_duration = analyze(sidecar, keylog, attempt_id=attempt_id,
                    phase=attempt['phase'], mtu=slot['mtu_bytes'], rtt_ms=slot['configured_rtt_ms'])
                host_randoms, _ = keylog_randoms(keylog)
                host_duration = handshake_duration_ns(extract(host_pcap, keylog, decode_as_tls=True),
                                                       host_randoms)
                base.update(analysis_status='PASS', analysis_error='',
                    client_hello_to_client_finished_ns=host_duration,
                    server_link_handshake_ns=server_duration,
                    server_segments=len(segment_list),
                    server_retransmissions_or_overlaps=sum(s['retransmission_or_overlap'] for s in segment_list),
                    server_retransmitted_or_overlapping_bytes=sum(s['overlap_bytes'] for s in segment_list),
                    server_tcp_payload_unique_bytes=sum(s['tcp_payload_bytes']-s['overlap_bytes']
                                                        for s in segment_list),
                    server_data_ack_median_ns=statistics.median(
                        s['ack_rtt_sample_ns'] for s in segment_list
                        if s['ack_rtt_sample_ns'] is not None) if any(
                        s['ack_rtt_sample_ns'] is not None for s in segment_list) else None,
                    server_link_pcap=str(sidecar.relative_to(ROOT)))
                segments.extend(segment_list)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                base.update(analysis_status='UNAVAILABLE', analysis_error=str(exc))
        else:
            base.update(analysis_status='INELIGIBLE', analysis_error='Target scenario or handshake failed')
        captures.append(base)
    return captures, segments


def write_csv(path, fields, rows):
    if path.exists():
        raise FileExistsError(path)
    with path.open('x', newline='') as output:
        writer = csv.DictWriter(output, fields)
        writer.writeheader(); writer.writerows(rows)


def summarize_slot(slot, rows):
    measured = [row for row in rows if row['phase'] == 'measured']
    eligible = [row for row in measured if row['analysis_status'] == 'PASS']
    times = [row['client_hello_to_client_finished_ns'] for row in eligible]
    segments = [row['server_segments'] for row in eligible]
    payload = [row['server_tcp_payload_unique_bytes'] for row in eligible]
    ack_times = [row['server_data_ack_median_ns'] for row in eligible
                 if row['server_data_ack_median_ns'] is not None]
    return dict(signature=slot['signature'], case=slot['case'],
        mtu_bytes=slot['mtu_bytes'], configured_rtt_ms=slot['configured_rtt_ms'],
        attempts=len(rows), measured_successes=sum(row['handshake_success'] for row in measured),
        measured_failures=sum(not row['handshake_success'] for row in measured),
        eligible_samples=len(eligible),
        handshake_median_ns=statistics.median(times) if times else '',
        handshake_mean_ns=statistics.mean(times) if times else '',
        server_segments_median=statistics.median(segments) if segments else '',
        server_tcp_payload_unique_bytes_median=statistics.median(payload) if payload else '',
        server_data_ack_median_ns=statistics.median(ack_times) if ack_times else '',
        server_retransmissions_total=sum(row['server_retransmissions_or_overlaps'] for row in eligible))


def command(slot, args):
    return [str(ROOT/'bin/stm32-measure'), '--no-meter', '--elf', str(args.elf),
            '--signature', slot['signature'], '--scenario-choice', str(slot['scenario_choice']),
            '--campaign-id', slot['campaign_id'], '--warmups', '5', '--handshakes', '100',
            '--network-mtu', str(slot['mtu_bytes']), '--network-rtt-ms',
            str(slot['configured_rtt_ms']), '--network-tools-image', args.network_tools_image,
            '--handshake-timeout', str(args.handshake_timeout),
            '--attempt-timeout', str(args.attempt_timeout),
            '--image', args.image, '--signature-fixtures', str(args.signature_fixtures)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='print 18 conditions, no state or Docker')
    parser.add_argument('--run', action='store_true', help='start or resume the matrix')
    parser.add_argument('--extra-ml-dsa-87', action='store_true')
    parser.add_argument('--new-matrix', action='store_true',
                        help='start another independent matrix while preserving older journals')
    parser.add_argument('--resume-state', type=Path)
    parser.add_argument('--elf', type=Path)
    parser.add_argument('--image')
    parser.add_argument('--network-tools-image')
    parser.add_argument('--signature-fixtures', type=Path)
    parser.add_argument('--handshake-timeout', type=float, default=120)
    parser.add_argument('--attempt-timeout', type=float, default=300)
    args = parser.parse_args(argv)
    if args.resume_state and args.new_matrix:
        parser.error('--resume-state and --new-matrix cannot be combined')
    if args.dry_run:
        for signature, choice, case, mtu, rtt in plan(args.extra_ml_dsa_87):
            print(f'{signature:10} {case:15} MTU={mtu} RTT={rtt} ms: 5 warmups + 100 measured')
        return 0
    if not args.run:
        parser.error('Choose --dry-run or --run')
    if not all((args.elf, args.image, args.network_tools_image, args.signature_fixtures)):
        parser.error('--run requires --elf, --image, --network-tools-image and --signature-fixtures')
    from docker_preflight import require_local_image
    args.image = require_local_image(args.image)
    args.network_tools_image = require_local_image(args.network_tools_image)
    args.elf = args.elf.expanduser().resolve()
    args.signature_fixtures = args.signature_fixtures.expanduser().resolve()
    if not args.elf.is_file() or not (args.signature_fixtures/'manifest.json').is_file():
        parser.error('ELF and pinned signature fixture bundle must exist')
    pinned_paths = {'elf': args.elf,
                    'signature_manifest': args.signature_fixtures/'manifest.json',
                    'network_tools_dockerfile': ROOT/'docker/Dockerfile.mtu-rtt',
                    'campaign_runner': ROOT/'host/mtu_rtt_campaign.py',
                    'network_lab': ROOT/'host/mtu_rtt_lab.py',
                    'network_proxy': ROOT/'host/mtu_rtt_proxy.py',
                    'network_configure': ROOT/'host/mtu_rtt_configure.py',
                    'segment_analyzer': ROOT/'host/mtu_rtt_segments.py'}
    pins = {name: digest(path) for name, path in pinned_paths.items()}
    folder = ROOT/'artifacts/mtu-rtt'
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder/'matrix.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.resume_state:
            state_path = args.resume_state.expanduser().resolve()
            if state_path.parent != folder.resolve():
                parser.error('--resume-state must name a journal in artifacts/mtu-rtt')
            state = json.loads(state_path.read_text())
            if (state['elf'] != str(args.elf) or state['image'] != args.image or
                    state['network_tools_image'] != args.network_tools_image or
                    state['signature_fixtures'] != str(args.signature_fixtures) or
                    state.get('input_sha256') != pins or
                    state.get('handshake_timeout') != args.handshake_timeout or
                    state.get('attempt_timeout') != args.attempt_timeout):
                parser.error('Pinned campaign inputs differ from the saved journal')
        else:
            if any(folder.glob('matrix-*.json')) and not args.new_matrix:
                parser.error('Existing matrix journal found; specify --resume-state or --new-matrix')
            state_path = folder/('matrix-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]+'.json')
            state = dict(schema=1, elf=str(args.elf), image=args.image,
                         network_tools_image=args.network_tools_image,
                         signature_fixtures=str(args.signature_fixtures),
                         handshake_timeout=args.handshake_timeout,
                         attempt_timeout=args.attempt_timeout,
                         input_sha256=pins,
                         slots=[dict(signature=signature, scenario_choice=choice, case=case,
                                     mtu_bytes=mtu, configured_rtt_ms=rtt,
                                     campaign_id=uuid.uuid4().hex[:16], status='pending')
                                for signature, choice, case, mtu, rtt in plan(args.extra_ml_dsa_87)])
            save(state_path, state)
        summaries = []
        for slot in state['slots']:
            if pins != {name: digest(path) for name, path in pinned_paths.items()}:
                raise ValueError('Pinned campaign inputs changed during matrix')
            if slot['status'] in ('complete', 'complete-with-failures'):
                with (folder/(slot['campaign_id']+'-attempts.csv')).open(newline='') as source:
                    previous = list(csv.DictReader(source))
                summaries.append(summarize_slot(slot, [dict(row,
                    handshake_success=row['handshake_success'] == 'True',
                    client_hello_to_client_finished_ns=int(row['client_hello_to_client_finished_ns'])
                        if row['client_hello_to_client_finished_ns'] else None,
                    server_segments=int(row['server_segments']) if row['server_segments'] else None,
                    server_tcp_payload_unique_bytes=int(row['server_tcp_payload_unique_bytes'])
                        if row['server_tcp_payload_unique_bytes'] else None,
                    server_data_ack_median_ns=int(row['server_data_ack_median_ns'])
                        if row['server_data_ack_median_ns'] else None,
                    server_retransmissions_or_overlaps=int(row['server_retransmissions_or_overlaps'])
                        if row['server_retransmissions_or_overlaps'] else 0) for row in previous]))
                continue
            measurement, _ = artifacts(slot)
            if slot['status'] == 'running' or measurement.exists():
                # Never overwrite a partial 105-attempt campaign or silently
                # substitute success retries. The operator can inspect it.
                if not (measurement/'campaign.json').is_file():
                    raise ValueError('Partial campaign retained: '+str(measurement))
                if json.loads((measurement/'campaign.json').read_text()).get('status') != 'complete':
                    raise ValueError('Partial campaign retained: '+str(measurement))
            else:
                slot['status'] = 'running'; save(state_path, state)
                with (folder/(slot['campaign_id']+'.log')).open('x') as log:
                    result = subprocess.run(command(slot, args), cwd=ROOT,
                                            stdout=log, stderr=subprocess.STDOUT)
                slot['runner_exit_code'] = result.returncode
                save(state_path, state)
                if result.returncode:
                    raise ValueError('Campaign failed; retained '+str(measurement))
            captures, segments = capture_rows(slot)
            if any(row['analysis_status'] == 'UNAVAILABLE' for row in captures):
                slot['status'] = 'analysis-incomplete'; save(state_path, state)
                raise ValueError('PCAP analysis incomplete; retained '+str(measurement))
            write_csv(folder/(slot['campaign_id']+'-attempts.csv'), CAPTURE_FIELDS, captures)
            write_csv(folder/(slot['campaign_id']+'-segments.csv'), SEGMENT_FIELDS, segments)
            slot['status'] = ('complete' if all(row['analysis_status'] == 'PASS' for row in captures
                                               if row['phase'] == 'measured') else 'complete-with-failures')
            summaries.append(summarize_slot(slot, captures))
            save(state_path, state)
        summary_path = folder/(state_path.stem+'-summary.csv')
        if not summary_path.exists():
            write_csv(summary_path, SUMMARY_FIELDS, summaries)
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
