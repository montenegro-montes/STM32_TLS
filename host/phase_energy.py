"""Estimated phase energy from one optional GPIO/TGI origin; no exact-clock claim."""
import csv
from decimal import Decimal
from pathlib import Path


PHASES = {
    'preparation_and_tls': ('time_ready', 'checks_end'),
    'pre_handshake_setup': ('time_ready', 'connect_begin'),
    'tls_handshake': ('connect_begin', 'connect_end'),
    'ca_load': ('ca_load_begin', 'ca_load_end'),
    'authority_load': ('authority_begin', 'authority_end'),
    'landmark_import': ('landmark_import_begin', 'landmark_import_end'),
    'certificate_processing_inclusive': ('cert_begin', 'cert_end'),
    'mtc_parse_policy_inclusive': ('mtc_parse_begin', 'mtc_parse_end'),
    'merkle_proof': ('merkle_begin', 'merkle_end'),
    'cosignatures': ('cosign_begin', 'cosign_end'),
    'landmark_proof': ('landmark_proof_begin', 'landmark_proof_end'),
    'peer_public_key_import': ('peer_key_begin', 'peer_key_end'),
    'post_connect_checks': ('connect_end', 'checks_end'),
    'application_inclusive': ('checks_end', 'application_end'),
    'cleanup_inclusive': ('application_end', 'run_end'),
    'negotiated_parameters_and_authentication_checks': ('connect_end', 'checks_end'),
    'application_send_1000': ('checks_end', 'application_send_end'),
    'application_receive_1000': ('application_send_end', 'application_end'),
    'tls_close_inclusive': ('tls_close_begin', 'tls_close_end'),
    'local_release_inclusive': ('local_free_begin', 'local_free_end'),
    'handshake_return_to_uart_tx_complete': ('connect_end', 'uart_tx_drain_end'),
}


def phase_windows(record, metadata, duration, adjustment=None):
    sync = metadata.get('synchronization')
    campaign_anchor = metadata.get('campaign_anchor')
    if metadata.get('trigger_mode', 'software') != 'hardware' or not isinstance(sync, dict):
        raise ValueError('Software acquisition has no physical phase origin')
    ack = record.get('runtime_selection_ack') or {}
    if campaign_anchor is not None:
        if (campaign_anchor.get('profile') != 'campaign-gpio-cycle-origin-v1' or
                not record.get('campaign_id') or record['campaign_id'] != metadata.get('campaign_id') or
                campaign_anchor.get('ready_id') != record.get('runtime_ready_id') or
                campaign_anchor.get('probe_attempt_id') != sync.get('attempt_id') or
                campaign_anchor.get('ready_id') != sync.get('ready_id')):
            raise ValueError('Campaign GPIO anchor does not match the attempt')
    elif (sync.get('profile') != 'pf13-single-edge-v1' or sync.get('origin_event') != 'energy_sync' or
            sync.get('attempt_id') != record.get('attempt_id') or
            not sync.get('ready_id') or sync['ready_id'] != record.get('runtime_ready_id') or
            ack.get('attempt_id') != record.get('attempt_id') or
            ack.get('ready_id') != sync['ready_id'] or ack.get('hardware_trigger') is not True or
            (record.get('gpio_sync') or {}).get('synchronization') != sync):
        raise ValueError('GPIO anchor and runtime selection are not associated with this attempt')
    arm_ns = metadata.get('armed_ack_received_monotonic_ns')
    probe = sync.get('probe_requested_host_monotonic')
    first_ns = metadata.get('first_sample_received_monotonic_ns')
    ack_time = sync.get('probe_ack_host_monotonic')
    if (not isinstance(arm_ns, int) or not isinstance(probe, (int, float)) or
            not isinstance(first_ns, int) or not isinstance(ack_time, (int, float)) or
            not arm_ns <= int(probe * 1e9) <= first_ns or ack_time < probe or
            sync.get('first_sample_received_monotonic_ns') != first_ns):
        raise ValueError('Hardware arming/probe/sample ordering is not confirmed')
    report = record.get('client_verdict') or {}
    if (record.get('target_trace_complete') is not True or report.get('passed') is not True or
            report.get('cycle_counter_enabled') is not True or report.get('overflow') is not False):
        raise ValueError('Complete successful cycle trace required for detailed energy')
    hz = report.get('core_clock_hz')
    if type(hz) is not int or hz <= 0:
        raise ValueError('Missing MCU clock frequency')
    points = {}
    repeats = {}
    allowed_repeats = {'time_ready', 'authority_begin', 'authority_end',
                       'connect_begin', 'local_free_begin', 'local_free_end'} if report.get('mode') in (17,18) else set()
    if report.get('mode')==18:
        allowed_repeats |= {'cert_begin','mtc_parse_begin','mtc_parse_end'}
    for point in report.get('points', []):
        name = point['event']
        if name in points:
            if name not in allowed_repeats or name in repeats:
                raise ValueError('Ambiguous duplicate trace events')
            repeats[name] = point
        else:
            points[name] = point
    if report.get('mode') in (17,18):
        if set(repeats) != allowed_repeats:
            raise ValueError('Incomplete two-attempt trace')
        sequence = (points['time_ready'], points['authority_begin'],
                    points['authority_end'], points['connect_begin'],
                    points['local_free_begin'], points['local_free_end'],
                    repeats['time_ready'], repeats['authority_begin'],
                    repeats['authority_end'], repeats['connect_begin'],
                    points['connect_end'], repeats['local_free_begin'],
                    repeats['local_free_end'])
        points['authority_retry_begin'] = repeats['authority_begin']
        points['authority_retry_end'] = repeats['authority_end']
        points['connect_retry_begin'] = repeats['connect_begin']
        points['initial_local_free_begin'] = points['local_free_begin']
        points['initial_local_free_end'] = points['local_free_end']
        points['local_free_begin'] = repeats['local_free_begin']
        points['local_free_end'] = repeats['local_free_end']
        if report.get('mode')==18:
            points['initial_cert_begin']=points['cert_begin']
            points['cert_begin']=repeats['cert_begin']
            points['initial_mtc_parse_begin']=points['mtc_parse_begin']
            points['initial_mtc_parse_end']=points['mtc_parse_end']
            points['mtc_parse_begin']=repeats['mtc_parse_begin']
            points['mtc_parse_end']=repeats['mtc_parse_end']
    if campaign_anchor is not None:
        if campaign_anchor.get('core_clock_hz') != hz:
            raise ValueError('MCU clock changed after the campaign anchor')
        origin = campaign_anchor
    elif 'energy_sync' not in points:
        raise ValueError('Firmware did not report the physical GPIO origin')
    elif not report['points'] or report['points'][0]['event'] != 'energy_sync':
        raise ValueError('GPIO origin must be the first reported trace event')
    else:
        origin = points['energy_sync']
    step = Decimal(1) / metadata['sample_rate_hz']

    def seconds(point):
        ticks = (point['target_tick_ms'] - origin['target_tick_ms']) & 0xffffffff
        cycles = (point['target_cycle32'] - origin['target_cycle32']) & 0xffffffff
        if campaign_anchor is not None:
            # Resolve 32-bit DWT wraps against the continuous HAL tick clock.
            expected = Decimal(ticks) * hz / 1000
            wraps = int(((expected - cycles) / (1 << 32)).to_integral_value())
            if wraps < 0 or ticks > 24*60*60*1000:
                raise ValueError('Invalid or excessively long campaign clock span')
            cycles += wraps * (1 << 32)
        value = Decimal(cycles) / hz
        if abs(value - Decimal(ticks) / 1000) > Decimal('0.002'):
            raise ValueError('Cycle origin disagrees with tick span; clock/wrap cannot be resolved')
        if adjustment is not None:
            value = Decimal(str(adjustment['offset_s'])) + Decimal(str(adjustment['scale'])) * value
        return value

    if report.get('mode') in (17,18) and any(seconds(later) < seconds(earlier)
                                        for earlier, later in zip(sequence, sequence[1:])):
        raise ValueError('Out-of-order two-attempt trace')

    windows, unavailable = {}, {}
    end_of_samples = Decimal(str(duration))
    phase_pairs = dict(PHASES)
    if report.get('mode') in (17,18):
        # tls_handshake starts at the first connect_begin and ends at the
        # successful connect_end, including the retry setup between sessions.
        phase_pairs['authority_load_retry'] = ('authority_retry_begin', 'authority_retry_end')
        phase_pairs['initial_attempt_until_release'] = ('connect_begin', 'initial_local_free_end')
        phase_pairs['initial_local_release_inclusive'] = ('initial_local_free_begin', 'initial_local_free_end')
        phase_pairs['retry_tls_handshake'] = ('connect_retry_begin', 'connect_end')
        phase_pairs['reconnect_transaction_inclusive'] = ('connect_begin', 'connect_end')
        if report.get('mode')==18:
            phase_pairs['initial_mtc_parse_policy_inclusive'] = ('initial_mtc_parse_begin','initial_mtc_parse_end')
            phase_pairs['initial_landmark_proof'] = ('landmark_proof_begin','landmark_proof_end')
    for name, (begin, end) in phase_pairs.items():
        if begin not in points or end not in points:
            continue
        first, last = seconds(points[begin]), seconds(points[end])
        if first < 0 or last <= first or last > end_of_samples:
            unavailable[name] = dict(status='UNAVAILABLE', reason='Phase is outside the preserved sample span')
        elif last - first < 2 * step:
            unavailable[name] = dict(status='UNAVAILABLE', reason='Phase shorter than two sample intervals')
        else:
            windows[name] = (first, last)
    details = record.get('client_metrics') or {}
    if details.get('status') == 'AVAILABLE':
        for span in details.get('spans', []):
            name = span['operation'] + '@' + str(span['id']).zfill(4)
            if span.get('measurement_kind')=='counter_snapshot':
                unavailable[name]=dict(status='NOT_APPLICABLE',energy_j=None,
                                       reason='Counter snapshot has no execution-energy window')
                continue
            if span.get('duration_ns') is None:
                unavailable[name] = dict(status='UNAVAILABLE', reason='Missing or inconsistent cycle span', energy_j=None)
                continue
            first, last = seconds(span['start']), seconds(span['end'])
            if first < 0 or last <= first or last > end_of_samples:
                unavailable[name] = dict(status='UNAVAILABLE', reason='Operation outside capture span', energy_j=None)
            elif last - first < 2 * step:
                unavailable[name] = dict(status='UNAVAILABLE', reason='Insufficient resolution: shorter than two sample intervals', energy_j=None)
            else:
                windows[name] = (first, last)
    return windows, unavailable


def integrate_phase_windows(path, windows, rate, voltage):
    """Integrate clipped linear sample segments in a single pass; windows may overlap."""
    charge = {name: Decimal(0) for name in windows}
    covered = {name: Decimal(0) for name in windows}
    step, reference = Decimal(1) / rate, Decimal(str(voltage))
    previous = None
    previous_id = -1
    ordered=sorted((start,end,name) for name,(start,end) in windows.items())
    cursor=0;active={}
    with Path(path).open(newline='') as source:
        for index, row in enumerate(csv.DictReader(source)):
            current = Decimal(row['current_a'])
            record_id = int(row['record_id'])
            if not current.is_finite() or current < 0 or record_id <= previous_id:
                raise ValueError('Invalid sample stream during phase integration')
            now = record_id * step
            if previous is not None and record_id == previous_id + 1:
                before, initial = previous
                while cursor<len(ordered) and ordered[cursor][0]<now:
                    start,end,name=ordered[cursor];active[name]=(start,end);cursor+=1
                for name, (start, end) in list(active.items()):
                    if end<=before:
                        del active[name];continue
                    left, right = max(before, start), min(now, end)
                    if right <= left:
                        continue
                    left_current = initial + (current - initial) * (left - before) / step
                    right_current = initial + (current - initial) * (right - before) / step
                    charge[name] += (left_current + right_current) * (right - left) / 2
                    covered[name] += right - left
            previous = (now, current)
            previous_id = record_id
    result = {}
    for name, (start, end) in windows.items():
        if abs(covered[name] - (end - start)) > Decimal('1e-15'):
            result[name] = dict(status='UNAVAILABLE', energy_j=None,
                                start_offset_s=float(start), end_offset_s=float(end),
                                duration_s=float(end-start),
                                reason='Current samples do not cover this phase; no interpolation across gaps')
            continue
        energy = charge[name] * reference
        result[name] = dict(status='ESTIMATED', start_offset_s=float(start),
                            end_offset_s=float(end), duration_s=float(end - start),
                            energy_j=float(energy), current_mean_a=float(charge[name] / (end - start)))
    return result


def analyze_phase_energy(record, metadata, path, duration):
    result = dict(status='UNAVAILABLE', tls_energy_j=None,
                  method='GPIO-origin plus MCU cycle offsets and linear sample interpolation',
                  clock_drift_calibrated=False, trigger_latency_calibrated=False,
                  sample_zero='Assumed at GPIO origin; first-sample trigger offset is uncalibrated',
                  nested_phases_additive=False)
    try:
        windows, unavailable = phase_windows(record, metadata, duration)
        if not windows:
            raise ValueError('No phase has sufficient sampled coverage')
        phases = integrate_phase_windows(path, windows, metadata['sample_rate_hz'], metadata['voltage_reference_v'])
        phases.update(unavailable)
        tls = phases.get('tls_handshake', {})
        result.update(status='ESTIMATED', phases=phases,
                      tls_energy_j=tls.get('energy_j'),
                      tls_energy_scope=('Two-connection recovery from first connect_begin through successful connect_end'
                                        if (record.get('client_verdict') or {}).get('mode') in (17,18) else
                                        'Single TLS connection from connect_begin through connect_end'),
                      sample_interval_s=1 / metadata['sample_rate_hz'],
                      timing_note='Sample resolution is not absolute accuracy; trigger/code latency and clock drift remain uncalibrated')
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, csv.Error) as exc:
        result['reason'] = str(exc)
    return result
