"""Offline acquisition energy with optional, explicitly estimated GPIO phase windows."""
import csv
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
from pathlib import Path
import re
from phase_energy import analyze_phase_energy


SCOPE = ('Whole software-triggered current acquisition, including activity before/after TLS; '
         'not a synchronized handshake or phase energy measurement')


def file_identity(path):
    digest = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
            size += len(block)
    return dict(bytes=size, sha256=digest.hexdigest())


def finite_decimal(text):
    value = Decimal(str(text))
    if not value.is_finite():
        raise ValueError('Non-finite power sample or reference')
    return value


def integrate_current_csv(path, rate, voltage, expected_samples):
    """Integrate first-to-last sample using record-index time, with no edge extrapolation."""
    if type(rate) is not int or rate not in (1000, 2000, 5000, 10000, 20000):
        raise ValueError('Unsupported ASCII sample rate')
    if type(expected_samples) is not int or expected_samples < 2:
        raise ValueError('At least two recorded samples are required')
    reference = finite_decimal(voltage)
    if not Decimal('1.6') <= reference <= Decimal('3.6'):
        raise ValueError('Invalid VOUT reference voltage')
    step = Decimal(1) / rate
    count = 0
    previous = peak = None
    charge = sample_sum = Decimal(0)
    with Path(path).open(newline='') as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ['record_id', 'time_s', 'current_a', 'voltage_reference_v']:
            raise ValueError('Unsupported direct-instrument CSV columns')
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise ValueError('Malformed current sample row')
            if not re.fullmatch(r'[0-9]+', row['record_id']):
                raise ValueError('Invalid sample record ID')
            if int(row['record_id']) != count:
                raise ValueError('Missing, duplicated or reordered sample records; no gap interpolation allowed')
            timestamp = finite_decimal(row['time_s'])
            expected_time = count * step
            # The recorder writes 12 significant digits for the relative time.
            tolerance = max(Decimal('1e-9'), abs(expected_time) * Decimal('1e-11'))
            if abs(timestamp - expected_time) > tolerance:
                raise ValueError('Sample time disagrees with record ID and sample rate')
            current = finite_decimal(row['current_a'])
            if current < 0:
                raise ValueError('Negative current in the supported instrument format')
            if finite_decimal(row['voltage_reference_v']) != reference:
                raise ValueError('CSV voltage reference differs from capture metadata')
            if previous is not None:
                charge += (previous + current) * step / 2
            previous = current
            peak = current if peak is None else max(peak, current)
            sample_sum += current
            count += 1
    if count != expected_samples:
        raise ValueError('CSV sample count differs from capture metadata')
    duration = (count - 1) * step
    energy = charge * reference
    metrics = dict(integrated_duration_s=duration,
                   nominal_sample_coverage_s=count * step,
                   voltage_reference_v=reference,
                   current_mean_a=charge / duration,
                   current_sample_mean_a=sample_sum / count,
                   current_peak_a=peak,
                   power_mean_w=energy / duration,
                   acquisition_energy_j=energy)
    numeric = {name: float(value) for name, value in metrics.items()}
    if not all(math.isfinite(value) for value in numeric.values()):
        raise ValueError('Power metrics exceed finite output range')
    return dict(numeric, samples=count, sample_rate_hz=rate,
                integration_method='Trapezoid from first to last sample; no extrapolation outside that span',
                mean_current_method='Time-weighted trapezoidal mean; separate arithmetic sample mean retained')


def analyze_campaign_acquisition(record, record_path, pcap, power_dir=None):
    """Locate the parent campaign without assigning its energy to one attempt."""
    campaign_id = record.get('campaign_id')
    if not isinstance(campaign_id, str) or not re.fullmatch(r'[0-9a-f]{16}', campaign_id):
        raise ValueError('Invalid campaign identity in host attempt')
    if (type(record.get('campaign_index')) is not int or record['campaign_index'] < 0 or
            record.get('campaign_phase') not in ('warmup', 'measured')):
        raise ValueError('Missing campaign attempt index or phase')
    campaign_path = Path(record_path).parent / 'campaign.json'
    campaign = json.loads(campaign_path.read_text())
    if (campaign.get('kind') != 'tls-campaign' or
            campaign.get('campaign', {}).get('campaign_id') != campaign_id):
        raise ValueError('Parent campaign identity differs from host attempt')
    matches = [r for r in campaign.get('attempts', []) if r.get('attempt_id') == record['attempt_id']]
    if (len(matches) != 1 or matches[0].get('index') != record.get('campaign_index') or
            matches[0].get('phase') != record.get('campaign_phase')):
        raise ValueError('Host attempt is not uniquely associated with the parent campaign')
    power = campaign.get('power', {})
    if power.get('mode') != 'automatic' or power.get('status') != 'complete':
        raise ValueError('Campaign current capture is not complete: '+str(power.get('status', 'missing')))
    captured = power.get('capture')
    if not isinstance(captured, dict) or captured.get('campaign_id') != campaign_id:
        raise ValueError('Power capture does not identify the parent campaign')
    # Reuse all existing PCAP, capture metadata and raw-file hash checks. This
    # copy is only an input adapter; the output explicitly retains campaign scope.
    adapted = dict(record, power_capture=captured)
    output = analyze_acquisition(adapted, record_path, pcap, power_dir)
    output.update(association_scope='campaign', campaign_id=campaign_id,
                  campaign_record=str(campaign_path), warmups_included=True,
                  scope='Whole campaign acquisition including warmups, pauses, setup and cleanup; not energy of the selected handshake')
    if not captured.get('campaign_anchor'):
        output.update(tls_energy_j=None, tls_window_aligned=False, tls_alignment_status='unavailable',
                      detailed=dict(status='UNAVAILABLE', reason='Campaign current samples lack synchronized per-handshake boundaries'))
    if output['status'] == 'AVAILABLE':
        output['association'] = 'Host attempt PCAP hash and campaign membership verified; campaign pins current-capture metadata and raw-file hashes'
    return output


def analyze_acquisition(record, record_path, pcap, power_dir=None):
    """Require exact host-attempt association and preserved sample-file identities."""
    output = dict(status='UNAVAILABLE', scope=SCOPE, acquisition_energy_j=None,
                  tls_energy_j=None, tls_window_aligned=False, tls_alignment_status='unavailable',
                  voltage_kind='Configured VOUT reference, not sampled voltage',
                  baseline_subtracted=False,
                  uncertainty='Instrument calibration, sample timing and voltage accuracy not established here')
    try:
        if not record or not record_path:
            raise ValueError('A matching host record is required to associate power samples')
        pcap = Path(pcap)
        if record.get('attempt_id') != pcap.stem:
            raise ValueError('Host attempt does not match the PCAP name')
        if file_identity(pcap)['sha256'] != (record.get('pcap') or {}).get('sha256'):
            raise ValueError('PCAP SHA-256 differs from the host attempt')
        recorded = record.get('power_capture')
        if not isinstance(recorded, dict):
            if record.get('campaign_id'):
                return analyze_campaign_acquisition(record, record_path, pcap, power_dir)
            raise ValueError('No direct-instrument power capture was recorded for this attempt')
        storage = recorded.get('storage_directory', 'power')
        if not isinstance(storage, str) or Path(storage).name != storage or storage in ('.', '..'):
            raise ValueError('Invalid recorded power directory')
        directory = Path(power_dir) if power_dir else Path(record_path).parent / storage
        output.update(host_record=str(record_path), power_directory=str(directory),
                      attempt_id=record['attempt_id'])
        metadata_path = directory / 'capture.json'
        metadata = json.loads(metadata_path.read_text())
        if recorded.get('campaign_id') is not None and metadata.get('campaign_id') != recorded['campaign_id']:
            raise ValueError('Power metadata campaign identity differs from the host campaign')
        fields = ('backend', 'sample_rate_hz', 'voltage_reference_v', 'samples',
                  'missing_samples', 'complete', 'end_received', 'error', 'files',
                  'acquisition_started', 'start_command_monotonic_ns', 'stop_command_monotonic_ns')
        if any(key not in metadata or key not in recorded or metadata[key] != recorded[key]
               for key in fields):
            raise ValueError('Power metadata differs from the host-attempt record')
        for key in ('trigger_mode', 'storage_directory', 'synchronization', 'armed_ack_received_monotonic_ns',
                    'first_sample_received_monotonic_ns', 'campaign_anchor'):
            if metadata.get(key) != recorded.get(key):
                raise ValueError('Synchronization metadata differs from host record: ' + key)
        if metadata['backend'] != 'stlink-v3pwr-api1-ascii':
            raise ValueError('Whole-acquisition integration supports the direct V3PWR ASCII backend only')
        if (metadata['complete'] is not True or metadata['end_received'] is not True or
                metadata['acquisition_started'] is not True or metadata['error'] is not None):
            raise ValueError('Power acquisition was not recorded as complete')
        if type(metadata['missing_samples']) is not int or metadata['missing_samples'] != 0:
            raise ValueError('Power acquisition reports missing or unknown sample loss')
        identities = {}
        sample_path = directory / 'current.csv'
        before = sample_path.stat()
        for name in ('current.csv', 'serial.raw', 'commands.jsonl'):
            expected = metadata['files'].get(name)
            if not isinstance(expected, dict):
                raise ValueError('Missing preserved file identity: ' + name)
            identities[name] = file_identity(directory / name)
            if identities[name] != expected:
                raise ValueError('Preserved power-file size/SHA-256 mismatch: ' + name)
        metrics = integrate_current_csv(sample_path, metadata['sample_rate_hz'],
                                        metadata['voltage_reference_v'], metadata['samples'])
        detailed = analyze_phase_energy(record, metadata, sample_path, metrics['integrated_duration_s'])
        after = sample_path.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('Current sample file changed during analysis')
        output.update(metrics, status='AVAILABLE', files=identities,
                      capture_metadata=metadata,
                      metadata=str(metadata_path), missing_samples=0,
                      association='Host attempt pins PCAP and power-file hashes; no physical TLS time alignment')
        output['trigger_mode'] = metadata.get('trigger_mode', 'software')
        output['detailed'] = detailed
        if output['trigger_mode'] == 'hardware':
            output['scope'] = 'Whole acquisition from a pre-TLS GPIO anchor, including activity outside individual TLS phases'
        if detailed['status'] == 'ESTIMATED':
            output.update(tls_energy_j=detailed['tls_energy_j'],
                          tls_window_aligned=detailed['tls_energy_j'] is not None,
                          tls_alignment_status='estimated' if detailed['tls_energy_j'] is not None else 'unavailable',
                          association='Host-pinned files plus an estimated physical GPIO origin; clocks/latency uncalibrated')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidOperation,
            OverflowError, csv.Error) as exc:
        if record and record.get('campaign_id'):
            output.update(association_scope='campaign',campaign_id=record['campaign_id'],
                          scope='Whole campaign acquisition; not the selected handshake',warmups_included=True)
        output['reason'] = str(exc)
    return output


def print_acquisition(result, include_phases=True):
    trigger = result.get('trigger_mode', 'software').upper()
    if result.get('association_scope') == 'campaign':
        print('  POWER - WHOLE CAMPAIGN ACQUISITION (shared across attempts)')
        print('    Campaign: '+result['campaign_id'])
        print('    Includes warmups, pauses and setup; not the energy of this handshake.')
    else:
        print('  POWER - WHOLE ' + trigger + '-TRIGGERED ACQUISITION')
    if result['status'] != 'AVAILABLE':
        print('    UNAVAILABLE: ' + result.get('reason', 'No power result'))
    else:
        print(f"    Samples / rate (Hz)          {result['samples']} / {result['sample_rate_hz']}")
        for label, name, unit, scale in (
                ('Integrated sample span', 'integrated_duration_s', 's', 1),
                ('Reference voltage', 'voltage_reference_v', 'V', 1),
                ('Time-weighted mean current', 'current_mean_a', 'mA', 1000),
                ('Peak sampled current', 'current_peak_a', 'mA', 1000),
                ('Mean power', 'power_mean_w', 'mW', 1000),
                ('Acquisition energy', 'acquisition_energy_j', 'mJ', 1000)):
            print(f"    {label:<29} {result[name] * scale:.6g} {unit}")
        print('    Trapezoidal integration from first to last sample; no edge extrapolation or baseline subtraction.')
        print('    Voltage is the configured reference; instrument accuracy/calibration is not verified here.')
    if not include_phases:
        return
    detailed = result.get('detailed') or {}
    if detailed.get('status') == 'ESTIMATED':
        print('  ESTIMATED PHASE ENERGY - GPIO ORIGIN; inclusive/nested phases do not sum')
        for name, phase in detailed['phases'].items():
            if phase['status'] == 'ESTIMATED':
                print(f"    {name:<37} {phase['energy_j'] * 1000:.6g} mJ; {phase['duration_s'] * 1000:.6g} ms")
            else:
                print(f"    {name:<37} UNAVAILABLE: {phase['reason']}")
        print('    GPIO/sample-zero latency and clock drift are uncalibrated; these are estimates.')
    else:
        print('    TLS-only/phase energy: UNAVAILABLE - ' + detailed.get('reason', 'no instrument-to-TLS synchronization'))
