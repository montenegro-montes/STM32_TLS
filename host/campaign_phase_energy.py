"""One-pass estimated phase energy for a campaign sharing a physical GPIO origin."""
import csv
import json
import statistics

from phase_energy import phase_windows, integrate_phase_windows
from prepare_run import atomic_text


def analyze_campaign_phases(rows, directory, power, adjustment=None):
    result=dict(status='UNAVAILABLE',trigger_latency_calibrated=False,clock_drift_calibrated=False,
                sample_zero='Assumed at requested PF13 origin; first sample delay is uncalibrated',
                nested_phases_additive=False,attempts={})
    if adjustment is not None:
        result.update(sync_adjustment=adjustment,
            sample_zero='Empirical offset/scale applied; absolute GPIO/sample latency remains unvalidated')
    metadata=power.get('capture',{})
    if power.get('status') not in ('complete','partial') or not metadata.get('campaign_anchor'):
        result['reason']='Complete GPIO-origin capture from updated firmware required';return result
    duration=(power['metrics']['integrated_duration_s'] if power.get('status')=='complete' else
              (metadata['next_record_id']-1)/metadata['sample_rate_hz'])
    all_windows={}
    for row in rows:
        identity=row['attempt_id']
        try:
            record=json.loads((directory/(identity+'-host.json')).read_text())
            if record.get('attempt_id')!=identity:raise ValueError('Host attempt identity mismatch')
            windows,missing=phase_windows(record,metadata,duration,adjustment)
            result['attempts'][identity]=dict(status='ESTIMATED' if windows else 'UNAVAILABLE',phases=missing)
            all_windows.update({identity+'/'+name:span for name,span in windows.items()})
        except (OSError,ValueError,KeyError,TypeError,ArithmeticError) as exc:
            result['attempts'][identity]=dict(status='UNAVAILABLE',reason=str(exc),phases={})
    try:
        integrated=integrate_phase_windows(directory/power['storage_directory']/'current.csv',all_windows,
                                            metadata['sample_rate_hz'],metadata['voltage_reference_v'])
    except (OSError,ValueError,KeyError,TypeError,ArithmeticError) as exc:
        result.update(status='UNAVAILABLE',reason=str(exc));return result
    for key,value in integrated.items():
        identity,name=key.rsplit('/',1);result['attempts'][identity]['phases'][name]=value
    for item in result['attempts'].values():
        item['status']=('ESTIMATED' if any(p.get('status')=='ESTIMATED'
                         for p in item['phases'].values()) else 'UNAVAILABLE')
    samples=[];phase_rows=[]
    for row in rows:
        item=result['attempts'][row['attempt_id']]
        tls=item['phases'].get('tls_handshake',{})
        energy=tls.get('energy_j')
        row['tls_energy_adjusted_estimated_j' if adjustment is not None else 'tls_energy_estimated_j']=energy
        row['phase_energy_adjusted_status' if adjustment is not None else 'phase_energy_status']=item['status']
        if row['phase']=='measured' and row['scenario_passed'] and row['handshake_success'] and energy is not None:
            samples.append(energy)
        for name,phase in item['phases'].items():
            phase_rows.append(dict(campaign_id=row['campaign_id'],attempt_id=row['attempt_id'],phase=row['phase'],
                                   signature_profile=row.get('signature_profile'),index=row['index'],
                                   x509_depth=row.get('x509_depth'),x509_omit_intermediate=row.get('x509_omit_intermediate'),
                                   operation=name,**phase))
    result.update(status='ESTIMATED' if any(p.get('status')=='ESTIMATED' for p in integrated.values()) else 'UNAVAILABLE',
                  measured_success_samples=len(samples),
                  measured_handshake_energy_mean_estimated_j=statistics.mean(samples) if samples else None,
                  measured_handshake_energy_median_estimated_j=statistics.median(samples) if samples else None)
    basename='phase-energy-adjusted' if adjustment is not None else 'phase-energy'
    atomic_text(directory/(basename+'.json'),json.dumps(result,indent=2)+'\n')
    columns=['campaign_id','attempt_id','signature_profile','x509_depth','x509_omit_intermediate','phase','index','operation','status',
             'start_offset_s','end_offset_s','duration_s','energy_j','current_mean_a','reason']
    if adjustment is not None:
        columns+=['sync_adjustment_sha256','sync_offset_s','sync_scale']
        for row in phase_rows:
            row.update(sync_adjustment_sha256=adjustment['source_sha256'],
                       sync_offset_s=adjustment['offset_s'],sync_scale=adjustment['scale'])
    with (directory/(basename+'.csv')).open('x',newline='') as output:
        writer=csv.DictWriter(output,columns,extrasaction='ignore');writer.writeheader();writer.writerows(phase_rows)
    return result
