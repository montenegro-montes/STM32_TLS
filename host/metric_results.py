"""Per-invocation results; energy comes from the existing sampled-current integrator."""
import csv
import json
import statistics
from collections import defaultdict
from prepare_run import atomic_text
from client_metrics import disjoint_duration_ns


def write_metric_results(directory, campaign):
    entries, attempts, totals = [], [], defaultdict(list)
    for attempt in campaign['results']:
        identity = attempt['attempt_id']
        try:
            record = json.loads((directory / (identity + '-host.json')).read_text())
        except (OSError, ValueError) as exc:
            attempts.append(dict(attempt_id=identity, status='UNAVAILABLE', reason=str(exc)))
            continue
        metrics = record.get('client_metrics') or dict(status='NOT_INSTRUMENTED', spans=[])
        attempts.append(dict(attempt_id=identity, phase=attempt['phase'], status=metrics['status'],
                             invocation_counts=metrics.get('invocation_counts'),
                             availability=metrics.get('availability'),
                             tls_bytes_sent=metrics.get('tls_bytes_sent'),
                             tls_bytes_received=metrics.get('tls_bytes_received'),
                             physical_uart_receive_bytes=metrics.get('physical_uart_receive_bytes'),
                             uart_tx_wire_bytes=metrics.get('uart_tx_wire_bytes'),
                             transport_audit=record.get('mcu_transport_audit')))
        eligible = (attempt['phase']=='measured' and attempt['scenario_passed'] and
                    attempt['handshake_success'] and metrics['status']=='AVAILABLE' and
                    record.get('client_verdict',{}).get('passed') is True and
                    record.get('pcap',{}).get('complete') is True and
                    record.get('pcap',{}).get('byte_audit',{}).get('status')=='matched')
        command=record.get('command') or []
        requested_group=command[command.index('--group')+1] if '--group' in command else None
        verdict=record.get('client_verdict') or {}
        mode=verdict.get('mode')
        grouped = defaultdict(list)
        for span in metrics.get('spans', []):
            name = span['operation']+'@'+str(span['id']).zfill(4)
            raw = campaign.get('phase_energy',{}).get('attempts',{}).get(identity,{}).get('phases',{}).get(name,{})
            if not raw and span.get('measurement_kind')=='counter_snapshot':
                raw=dict(status='NOT_APPLICABLE',reason='Counter snapshot has no energy window')
            adjusted = campaign.get('phase_energy_adjusted',{}).get('attempts',{}).get(identity,{}).get('phases',{}).get(name,{})
            entry = dict(span, campaign_id=campaign['campaign']['campaign_id'],
                         attempt_id=identity, index=attempt['index'], phase=attempt['phase'],
                         scenario=attempt['scenario'], signature_profile=campaign.get('signature_profile'),
                         case='x509' if mode in (1,2,3) else 'mtc' if mode in (9,13,16,17,18,19,20) else None,
                         mtc_mode='standalone' if mode==9 else 'landmark' if mode==13 else
                                  'landmark-unavailable' if mode==16 else 'reconnect' if mode==17 else
                                  'coverage-reconnect' if mode==18 else
                                  'landmark-expired' if mode==19 else
                                  'landmark-corrupted' if mode==20 else None,
                         client_mode=mode, requested_group=requested_group,
                         reported_group_id=verdict.get('group'),
                         x509_depth=campaign.get('x509_depth'), firmware_sha256=campaign.get('firmware_sha256'),
                         core_clock_hz=record.get('client_verdict',{}).get('core_clock_hz'),
                         tls_handshake_success=attempt['handshake_success'],
                         enclosing_attempt_result=attempt.get('result'),
                         scenario_passed=attempt['scenario_passed'], eligible_for_statistics=eligible,
                         capture_id=campaign['campaign']['campaign_id'],
                         energy_j=raw.get('energy_j'), energy_adjusted_estimated_j=adjusted.get('energy_j'),
                         energy_status=raw.get('status','UNAVAILABLE'),
                         energy_reason=raw.get('reason', '' if raw.get('status') == 'ESTIMATED' else
                                               'No associated resolved sampled-current window'),
                         energy_measurement_state=('RESOLUTION_INSUFFICIENT' if
                             'resolution' in raw.get('reason','').lower() else raw.get('status','UNAVAILABLE')),
                         energy_adjusted_status=adjusted.get('status','UNAVAILABLE'))
            entries.append(entry)
            grouped[span['operation']].append(entry)
        if eligible:
            for operation, spans in grouped.items():
                # Only disjoint invocations of the SAME operation may be summed.
                duration=disjoint_duration_ns(spans)
                if duration is not None:
                    totals[operation].append(duration)
    result = dict(schema=1, attempts=attempts, spans=entries, nested_spans_additive=False,
                  time_unit='ns', energy_unit='J', measurement='elapsed MCU execution including interrupts',
                  statistics_scope='Measured target-PASS full handshakes with complete PCAP/bridge byte audit; warmups/errors retained but excluded',
                  statistics={op:dict(connection_samples=len(values),
                                      inclusive_duration_mean_ns=statistics.mean(values))
                              for op,values in totals.items()})
    atomic_text(directory/'operation-metrics.json',json.dumps(result,indent=2)+'\n')
    columns=['campaign_id','attempt_id','index','phase','scenario','case','mtc_mode','client_mode',
             'requested_group','reported_group_id','signature_profile','x509_depth',
             'firmware_sha256','core_clock_hz','capture_id','id','parent_id','operation',
             'certificate_position','algorithm_code','algorithm_namespace','calls','api_result',
             'coarse_parent','execution_placement',
             'measurement_kind',
             'verification_valid','status','cycles','duration_ns','bytes',
             'completion_status','enclosing_attempt_result',
             'tls_handshake_success','scenario_passed','eligible_for_statistics','inclusive',
             'energy_j','energy_status','energy_reason','energy_adjusted_estimated_j','energy_adjusted_status']
    columns+=['energy_measurement_state']
    with (directory/'operation-metrics.csv').open('x',newline='') as output:
        writer=csv.DictWriter(output,columns,extrasaction='ignore')
        writer.writeheader();writer.writerows(entries)
    return dict(status='AVAILABLE' if entries else 'NOT_INSTRUMENTED',span_count=len(entries),
                json='operation-metrics.json',csv='operation-metrics.csv')
