"""Offline presentation of existing RAM spans and verified sampled-current windows."""
from collections import defaultdict
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import struct

from client_metrics import OPERATIONS, ENTRY, parse_metrics, assemble_metrics, disjoint_duration_ns
from phase_energy import PHASES, phase_windows, integrate_phase_windows
from acquisition_analysis import file_identity


def read_details(record):
    """Revalidate stored wire fields; never trust a derived operation CSV as input."""
    if not record:
        return dict(status='NOT_INSTRUMENTED',spans=[],reason='No matching target report')
    report=record.get('client_verdict') or {}
    fragments=[event for event in record.get('bridge_events',[]) if event.get('event')=='client_metrics']
    saved=record.get('client_metrics') or {}
    if not fragments:
        if saved.get('spans') or saved.get('status')=='UNAVAILABLE':
            return dict(status='UNAVAILABLE',spans=[],reason='Missing source metric fragments: '+str(saved.get('reason') or 'derived data only'))
        return dict(status='NOT_INSTRUMENTED',spans=[],reason='No detailed extension in this capture')
    try:
        kinds={name:kind for kind,name in OPERATIONS.items()}
        decoded=[]
        for event in fragments:
            if event.get('attempt_id')!=record.get('attempt_id'):
                raise ValueError('Metric fragment belongs to another attempt')
            f=event['fragment']
            if f.get('version')!=1 or type(f.get('overflow')) is not bool or type(f.get('enabled')) is not bool:
                raise ValueError('Invalid saved metric header')
            payload=bytes.fromhex(f['boot_id'])+bytes.fromhex(f['session_id'])
            if len(payload)!=16:raise ValueError('Invalid fragment identities')
            payload+=bytes([1,int(f['overflow'])|int(f['enabled'])<<1])
            payload+=struct.pack('!HHBB',f['total'],f['first'],len(f['rows']),0)
            for offset,row in enumerate(f['rows']):
                if row['id']!=f['first']+offset:raise ValueError('Metric row index mismatch')
                validity=row.get('verification_valid')
                flags=int(row['closed'])|(0 if validity is None else 2|int(validity)<<2)
                payload+=ENTRY.pack(65535 if row['parent_id'] is None else row['parent_id'],
                    kinds[row['operation']],flags,row['algorithm_code'],
                    65535 if row['certificate_position'] is None else row['certificate_position'],0,
                    row['api_result'],row['start']['target_tick_ms'],row['start']['target_cycle32'],
                    row['end']['target_tick_ms'],row['end']['target_cycle32'],row.get('bytes') or 0)
            decoded.append(parse_metrics(payload))
        if report.get('boot_id')!=(record.get('retry_boot_id') or record.get('confirmed_boot_id')):
            raise ValueError('Detailed report does not match confirmed boot')
        details=assemble_metrics(report,decoded)
        for row in details['spans']:
            if row['parent_id'] is None or row.get('duration_ns') is None:continue
            parent=details['spans'][row['parent_id']]
            if parent.get('duration_ns') is None:continue
            if (row['start_elapsed_ns']<parent['start_elapsed_ns'] or
                    row['start_elapsed_ns']+row['duration_ns']>
                    parent['start_elapsed_ns']+parent['duration_ns']+1):
                raise ValueError('Child metric falls outside its parent')
        return details
    except (KeyError,TypeError,ValueError,OverflowError,struct.error) as exc:
        return dict(status='UNAVAILABLE',spans=[],reason=str(exc))


def saved_adjustment(campaign, directory, metadata):
    """Validate the archived fit actually selected for this campaign, not today's latest fit."""
    selected=campaign.get('sync_adjustment') or {}
    if not selected:return None
    if selected.get('capture_match_confirmed') is not True:
        raise ValueError('Saved synchronization fit was not matched to this capture')
    name=selected.get('archived_source','sync-calibration.json')
    if Path(name).name!=name:raise ValueError('Invalid calibration archive name')
    raw=(Path(directory)/name).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=selected.get('source_sha256'):
        raise ValueError('Archived synchronization SHA-256 mismatch')
    data=json.loads(raw);fit=data['fit']
    if (data.get('schema')!=1 or data.get('kind')!='cpu-load-sync-calibration' or data.get('status')!='PROVISIONAL' or
            fit.get('mapping')!='sample_time_s = offset_s + scale * mcu_elapsed_s' or
            fit.get('status')!='PROVISIONAL'):
        raise ValueError('Unsupported archived synchronization fit')
    for field in ('offset_s','scale','max_residual_s'):
        if (type(selected.get(field)) not in (int,float) or not math.isfinite(selected[field]) or
                selected[field]!=fit.get(field)):
            raise ValueError('Archived synchronization coefficient mismatch')
    if (abs(selected['offset_s'])>0.02 or abs(selected['scale']-1)>0.005 or
            not 0<=selected['max_residual_s']<=0.003 or fit.get('matched_edges')!=11):
        raise ValueError('Archived fit exceeds provisional bounds')
    captured=data.get('capture') or {}
    if (data.get('sample_rate_hz')!=selected.get('sample_rate_hz') or
            data.get('pattern',{}).get('core_clock_hz')!=selected.get('core_clock_hz') or
            data.get('clock_reference',{}).get('lse_msi_enabled')!=selected.get('lse_msi_enabled') or
            data.get('sample_sha256')!=selected.get('sample_sha256') or
            captured.get('files',{}).get('current.csv',{}).get('sha256')!=selected.get('sample_sha256') or
            captured.get('identity')!=selected.get('meter_identity') or
            captured.get('firmware')!=selected.get('meter_firmware') or
            captured.get('voltage_reference_v')!=selected.get('voltage_reference_v')):
        raise ValueError('Archived synchronization source identity mismatch')
    from sync_adjustment import validate_capture
    validate_capture(selected,dict(mode='automatic',capture=metadata),
                     campaign.get('clock_reference',{}).get('lse_msi_enabled'))
    return selected


def phase_reports(records, power, campaign=None, directory=None):
    """All selected-attempt windows, one sample pass per raw/adjusted mapping."""
    output={identity:dict(status='UNAVAILABLE',phases={},adjusted_phases={},
                        reason=power.get('reason','No verified sampled-current capture')) for identity in records}
    if power.get('status')!='AVAILABLE' or not power.get('capture_metadata'):
        return output
    metadata=power['capture_metadata']
    path=Path(power['power_directory'])/'current.csv'
    expected=power['files']['current.csv']
    try:
        if file_identity(path)!=expected:raise ValueError('Current samples changed after validation')
        adjustment=None;adjustment_error=None
        if campaign is not None and directory is not None:
            try:adjustment=saved_adjustment(campaign,directory,metadata)
            except (OSError,ValueError,KeyError,TypeError) as exc:adjustment_error=str(exc)
        for label,correction in (('phases',None),('adjusted_phases',adjustment)):
            if label=='adjusted_phases' and correction is None:continue
            windows={}
            for identity,record in records.items():
                try:
                    spans,missing=phase_windows(record,metadata,power['integrated_duration_s'],correction)
                    output[identity][label]=missing
                    windows.update({identity+'/'+name:window for name,window in spans.items()})
                    if correction:output[identity]['sync_adjustment_sha256']=correction['source_sha256']
                except (ValueError,KeyError,TypeError,ArithmeticError) as exc:
                    output[identity]['reason']=str(exc)
            measured=integrate_phase_windows(path,windows,metadata['sample_rate_hz'],metadata['voltage_reference_v']) if windows else {}
            for key,phase in measured.items():
                identity,name=key.split('/',1);output[identity][label][name]=phase
        if file_identity(path)!=expected:raise ValueError('Current samples changed during analysis')
        for item in output.values():
            item['status']='ESTIMATED' if any(p.get('status')=='ESTIMATED' for p in item['phases'].values()) else 'UNAVAILABLE'
            if item['status']=='ESTIMATED':item.pop('reason',None)
            elif item.get('reason')=='No verified sampled-current capture':
                item['reason']='No raw phase window has sufficient sampled coverage'
            item['adjustment_status']='ESTIMATED' if any(
                phase.get('status')=='ESTIMATED' for phase in item['adjusted_phases'].values()) else 'UNAVAILABLE'
            item['adjustment_reason']=adjustment_error or ('No saved adjustment selected' if adjustment is None else 'Provisional archived fit; absolute alignment not validated')
    except (OSError,ValueError,KeyError,TypeError,ArithmeticError) as exc:
        for identity in output:output[identity]=dict(status='UNAVAILABLE',phases={},adjusted_phases={},reason=str(exc))
    return output


def operation_report(details, energy=None):
    energy=energy or {};spans=[];grouped=defaultdict(list)
    for original in details.get('spans',[]):
        span=dict(original);key=span['operation']+'@'+str(span['id']).zfill(4)
        raw=energy.get('phases',{}).get(key,{})
        adjusted=energy.get('adjusted_phases',{}).get(key,{})
        span.update(energy_j=raw.get('energy_j'),energy_status=raw.get('status','UNAVAILABLE'),
                    energy_reason=raw.get('reason',energy.get('reason','No resolved sampled-current window')),
                    energy_adjusted_estimated_j=adjusted.get('energy_j'),
                    energy_adjusted_status=adjusted.get('status','UNAVAILABLE'))
        if span.get('measurement_kind')=='counter_snapshot':
            span.update(energy_j=None,energy_status='NOT_APPLICABLE',energy_reason='Counter has no execution window')
        spans.append(span);grouped[span['operation']].append(span)
    groups=[]
    for name,items in grouped.items():
        duration=disjoint_duration_ns(items)
        def total(field):
            values=[item.get(field) for item in items]
            return sum(values) if duration is not None and all(value is not None for value in values) else None
        groups.append(dict(operation=name,calls=len(items) if details.get('status')=='AVAILABLE' else None,
            duration_ns=duration,cycles=total('cycles'),energy_j=total('energy_j'),
            energy_adjusted_estimated_j=total('energy_adjusted_estimated_j'),
            bytes=sum(item['bytes'] for item in items) if all(item.get('bytes') is not None for item in items) and details.get('status')=='AVAILABLE' else None,
            status='AVAILABLE' if duration is not None else 'NOT_APPLICABLE' if all(item.get('measurement_kind')=='counter_snapshot' for item in items) else 'UNAVAILABLE'))
        group=groups[-1]
        group['energy_status']=('NOT_APPLICABLE' if group['status']=='NOT_APPLICABLE' else
                                'ESTIMATED' if group['energy_j'] is not None else 'UNAVAILABLE')
        group['energy_reason']=(None if group['energy_j'] is not None else
            next((item.get('energy_reason') for item in items if item.get('energy_j') is None),
                 'Overlapping or incomplete same-operation windows; no aggregate energy'))
    return dict(status=details.get('status','NOT_INSTRUMENTED'),reason=details.get('reason'),
        spans=spans,groups=groups,availability=details.get('availability',{}),
        tls_connection_bytes_sent=details.get('tls_bytes_sent'),tls_connection_bytes_received=details.get('tls_bytes_received'),
        uart_tx_wire_bytes=details.get('uart_tx_wire_bytes'),uart_rx_wire_bytes=details.get('physical_uart_receive_bytes'),
        phase_energy=energy,nested_groups_additive=False,time_unit='ns',energy_unit='J')


def flatten_operations(report):
    values={}
    for name in ('tls_connection_bytes_sent','tls_connection_bytes_received','uart_tx_wire_bytes','uart_rx_wire_bytes'):
        values['stm32_'+name]=report.get(name)
    for group in report.get('groups',[]):
        for field in ('calls','duration_ns','cycles','bytes','energy_j','energy_adjusted_estimated_j','status','energy_status','energy_reason'):
            values['stm32_op_'+group['operation']+'_'+field]=group.get(field)
    for label,suffix in (('phases','energy_estimated_j'),('adjusted_phases','energy_adjusted_estimated_j')):
        for name,phase in report.get('phase_energy',{}).get(label,{}).items():
            if '@' not in name:values['stm32_phase_'+name+'_'+suffix]=phase.get('energy_j')
    return values


def print_operations(report):
    print('  STM32 OPERATIONS - '+report['status']+' (inclusive; nested groups do not sum)')
    if report.get('reason'):print('    '+report['reason'])
    def show(value,divisor=1):return 'unavailable' if value is None else f'{Decimal(value)/Decimal(divisor):.6g}'
    if report['status']=='AVAILABLE':
        print('    Operation                                  Calls       ms      bytes       raw mJ    adjusted mJ')
        for group in report['groups']:
            duration='n/a' if group['status']=='NOT_APPLICABLE' else show(group['duration_ns'],10**6)
            print(f"    {group['operation']:<42} {str(group['calls']):>5} {duration:>11} {show(group['bytes']):>10} {show(group['energy_j'],0.001):>12} {show(group['energy_adjusted_estimated_j'],0.001):>12}")
        print('    TLS connection callback bytes sent/received: '+str((report['tls_connection_bytes_sent'],report['tls_connection_bytes_received'])))
        print('    UART wire bytes TX/RX (framing/control included): '+str((report['uart_tx_wire_bytes'],report['uart_rx_wire_bytes'])))
    if report.get('phase_energy',{}).get('adjustment_reason'):print('    Adjustment: '+report['phase_energy']['adjustment_reason'])


def print_phase_report(energy):
    print('  SELECTED ATTEMPT PHASE ENERGY - '+energy.get('status','UNAVAILABLE')+' (nested phases do not sum)')
    raw=energy.get('phases',{});adjusted=energy.get('adjusted_phases',{})
    if not raw:
        print('    '+energy.get('reason','No verified sampled-current alignment'));return
    print('    Phase                                  sample-window ms     raw mJ    adjusted mJ')
    def show(value,scale=1):return 'unavailable' if value is None else f'{value*scale:.6g}'
    for name in list(PHASES)+[key for key in raw if key not in PHASES]:
        if name not in raw:continue
        phase=raw[name]
        if '@' in name or name=='post_connect_checks' and 'negotiated_parameters_and_authentication_checks' in raw:
            continue
        print(f"    {name:<43} {show(phase.get('duration_s'),1000):>12} {show(phase.get('energy_j'),1000):>12} {show(adjusted.get(name,{}).get('energy_j'),1000):>12}")
        if phase.get('reason'):print('      '+phase['reason'])
    print('    Configured VOUT reference; empirical alignment estimates, not absolute calibration.')
