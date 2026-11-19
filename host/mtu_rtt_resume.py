"""Resume a pinned MTU/RTT matrix, retaining interrupted condition artifacts."""
import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import fcntl
import io
import json
import os
from pathlib import Path
import uuid

from docker_preflight import require_local_image
from mtu_rtt_campaign import ROOT, artifacts, digest, main as run_matrix


def pinned_paths(state):
    elf = Path(state['elf'])
    fixtures = Path(state['signature_fixtures'])
    return {
        'elf': elf,
        'signature_manifest': fixtures/'manifest.json',
        'network_tools_dockerfile': ROOT/'docker/Dockerfile.mtu-rtt',
        'campaign_runner': ROOT/'host/mtu_rtt_campaign.py',
        'network_lab': ROOT/'host/mtu_rtt_lab.py',
        'network_proxy': ROOT/'host/mtu_rtt_proxy.py',
        'network_configure': ROOT/'host/mtu_rtt_configure.py',
        'segment_analyzer': ROOT/'host/mtu_rtt_segments.py',
    }


def validate_inputs(state):
    if {name: digest(path) for name, path in pinned_paths(state).items()} != state['input_sha256']:
        raise ValueError('Pinned files changed; journal was not modified')
    if (require_local_image(state['image']) != state['image'] or
            require_local_image(state['network_tools_image']) != state['network_tools_image']):
        raise ValueError('Pinned Docker images changed; journal was not modified')


def normalize_saved_ack_medians(state, folder):
    """Make integral CSV medians readable by the pinned runner's int parser."""
    planned = []
    for slot in state['slots']:
        if slot['status'] not in ('complete', 'complete-with-failures'):
            continue
        path = folder/(slot['campaign_id']+'-attempts.csv')
        original = path.read_bytes()
        source = io.StringIO(original.decode('utf-8'), newline='')
        reader = csv.DictReader(source)
        if not reader.fieldnames or 'server_data_ack_median_ns' not in reader.fieldnames:
            raise ValueError(f'ACK median column missing from {path}')
        rows = list(reader)
        if len(rows) != 105:
            raise ValueError(f'Expected 105 saved attempts in {path}')
        changed = 0
        for row in rows:
            value = row['server_data_ack_median_ns']
            if not value:
                continue
            try:
                number = Decimal(value)
            except InvalidOperation as exc:
                raise ValueError(f'Invalid ACK median in {path}: {value}') from exc
            if not number.is_finite() or number != number.to_integral_value():
                raise ValueError(f'Nonintegral ACK median in {path}: {value}; CSV was not changed')
            canonical = str(int(number))
            if canonical != value:
                row['server_data_ack_median_ns'] = canonical
                changed += 1
        if changed:
            output = io.StringIO(newline='')
            writer = csv.DictWriter(output, reader.fieldnames)
            writer.writeheader()
            writer.writerows(rows)
            planned.append((path, original, output.getvalue().encode('utf-8'), changed))
    for path, original, replacement, changed in planned:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        backup = path.with_name(path.name + f'.before-resume-{stamp}-{uuid.uuid4().hex[:6]}.bak')
        with backup.open('xb') as output:
            output.write(original)
        temporary = path.with_name(path.name + f'.resume-{uuid.uuid4().hex}.tmp')
        with temporary.open('xb') as output:
            output.write(replacement)
        os.replace(temporary, path)
        print(f'Normalized {changed} integral ACK medians in {path}; backup: {backup}')


def recover(journal):
    folder = (ROOT/'artifacts/mtu-rtt').resolve()
    journal = journal.expanduser().resolve()
    if journal.parent != folder or not journal.name.startswith('matrix-') or journal.suffix != '.json':
        raise ValueError('Expected a matrix journal in artifacts/mtu-rtt')
    with (folder/'matrix.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError('A matrix controller is still running; journal was not modified') from exc
        original = journal.read_bytes()
        state = json.loads(original)
        validate_inputs(state)
        normalize_saved_ack_medians(state, folder)
        running = [(index, slot) for index, slot in enumerate(state['slots'])
                   if slot['status'] == 'running']
        if len(running) > 1:
            raise ValueError('More than one running condition; journal was not modified')
        if running:
            index, slot = running[0]
            if any(previous['status'] not in ('complete', 'complete-with-failures')
                   for previous in state['slots'][:index]):
                raise ValueError('Earlier condition is incomplete; journal was not modified')
            measurement, _ = artifacts(slot)
            record_path = measurement/'campaign.json'
            record = json.loads(record_path.read_text()) if record_path.is_file() else None
            if record and record.get('status') == 'complete':
                if len(record.get('results', [])) != 105:
                    raise ValueError('Complete condition has an unexpected result count')
                for suffix in ('-attempts.csv', '-segments.csv'):
                    derived = folder/(slot['campaign_id']+suffix)
                    if derived.exists():
                        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
                        backup = derived.with_name(derived.name + f'.before-resume-{stamp}-{uuid.uuid4().hex[:6]}.bak')
                        os.replace(derived, backup)
                        print(f'Retained interrupted analysis CSV: {backup}')
                print(f'Condition {index + 1} finished acquisition; continuing its analysis')
            else:
                old_id = slot['campaign_id']
                new_id = uuid.uuid4().hex[:16]
                while (list((ROOT/'artifacts/measurement').glob(f'campaign-{new_id}-*')) or
                       list(folder.glob(f'{new_id}-*'))):
                    new_id = uuid.uuid4().hex[:16]
                stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
                backup = journal.with_name(journal.name + f'.before-recovery-{stamp}-{uuid.uuid4().hex[:6]}.bak')
                with backup.open('xb') as output:
                    output.write(original)
                slot.setdefault('retained_partial_campaigns', []).append({
                    'campaign_id': old_id,
                    'result_count': len(record.get('results', [])) if record else None,
                    'campaign_status': record.get('status') if record else 'missing',
                    'path': str(measurement),
                    'retained_utc': datetime.now(timezone.utc).isoformat(),
                })
                slot['campaign_id'] = new_id
                slot['status'] = 'pending'
                slot.pop('runner_exit_code', None)
                state['updated_utc'] = datetime.now(timezone.utc).isoformat()
                temporary = journal.with_name(journal.name + f'.recovery-{uuid.uuid4().hex}.tmp')
                with temporary.open('x') as output:
                    json.dump(state, output, indent=2)
                    output.write('\n')
                os.replace(temporary, journal)
                print(f'Condition {index + 1}: retained partial campaign {old_id}')
                print(f'Condition {index + 1}: repeating all 105 attempts as {new_id}')
                print(f'Journal backup: {backup}')
        else:
            print('No interrupted condition; continuing pending conditions')
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journal', type=Path)
    args = parser.parse_args(argv)
    try:
        state = recover(args.journal)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.exit(1, f'Recovery stopped: {exc}\n')
    return run_matrix([
        '--run', '--resume-state', str(args.journal),
        '--elf', state['elf'],
        '--signature-fixtures', state['signature_fixtures'],
        '--image', state['image'],
        '--network-tools-image', state['network_tools_image'],
        '--handshake-timeout', str(state['handshake_timeout']),
        '--attempt-timeout', str(state['attempt_timeout']),
    ])


if __name__ == '__main__':
    raise SystemExit(main())
