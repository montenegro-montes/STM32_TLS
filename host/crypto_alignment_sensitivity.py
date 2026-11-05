#!/usr/bin/env python3
"""Reintegrate saved primitive windows under hypothetical clock mappings.

This is sensitivity analysis, not an alignment calibration. It never changes the
original CSV or upgrades PROVISIONAL status.
"""
import argparse
import csv
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path

from phase_energy import integrate_phase_windows
from run_crypto_microbench import elapsed, parse_lines


def scenarios(text):
    try:
        values=[Decimal(item.strip()) for item in text.split(',')]
    except InvalidOperation as exc:
        raise ValueError('Scenario values must be decimal numbers') from exc
    if not values or any(not x.is_finite() for x in values) or len(values)!=len(set(values)):
        raise ValueError('Scenario values must be finite and unique')
    return values


def file_sha256(path):
    digest=hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024*1024), b''):
            digest.update(block)
    return digest.hexdigest()


def analyze(operation_dir, offsets_ms, drifts_ppm):
    power=operation_dir/'power'
    current=power/'current.csv'
    metadata=json.loads((power/'capture.json').read_text())
    expected=(metadata.get('files') or {}).get('current.csv',{}).get('sha256')
    if (not expected or file_sha256(current)!=expected or
            not metadata.get('complete') or metadata.get('trigger_mode')!='hardware' or
            metadata.get('missing_samples') or metadata.get('automatic_calibrations_during_capture')):
        raise ValueError('Raw current hash, hardware trigger or sample continuity is invalid')
    operation_id=int(operation_dir.name.removeprefix('op-'))
    anchor,rows=parse_lines((operation_dir/'uart.log').read_text().splitlines(),operation_id)
    origin,hz=anchor
    rate=metadata['sample_rate_hz']
    capture_end=Decimal(metadata['samples']-1)/Decimal(rate)
    windows={}
    skipped=[]
    for offset_ms in offsets_ms:
        for drift_ppm in drifts_ppm:
            scenario=(str(offset_ms),str(drift_ppm))
            offset=offset_ms/1000
            scale=Decimal(1)+drift_ppm/1000000
            if scale<=0:
                raise ValueError('Clock scale must stay positive')
            candidates={}
            for row in rows:
                key=(scenario,row['batch'],row['phase'])
                start=offset+scale*elapsed(row['start'],origin,hz)
                end=offset+scale*elapsed(row['end'],origin,hz)
                if start<0 or end<=start or end>capture_end or end-start<Decimal(2)/rate:
                    skipped.append(dict(offset_ms=str(offset_ms),drift_ppm=str(drift_ppm),
                                        reason='At least one interval lies outside resolved samples'))
                    candidates={}
                    break
                candidates[key]=(start,end)
            windows.update(candidates)
    if not windows:
        raise ValueError('No scenario has fully sampled intervals')
    integrated=integrate_phase_windows(current,windows,rate,metadata['voltage_reference_v'])
    result=[]
    for offset_ms in offsets_ms:
        for drift_ppm in drifts_ppm:
            scenario=(str(offset_ms),str(drift_ppm))
            if (scenario,0,'active') not in windows:
                continue
            active_energy=adjusted_energy=duration=0.0
            calls=0
            for batch in range(10):
                active=integrated[(scenario,batch,'active')]
                idle=integrated[(scenario,batch,'idle')]
                if active['status']!='ESTIMATED' or idle['status']!='ESTIMATED':
                    raise ValueError('Current stream does not cover a scenario window')
                count=next(row['calls'] for row in rows if row['batch']==batch and row['phase']=='active')
                e=float(active['energy_j']);t=float(active['duration_s'])
                idle_power=float(idle['energy_j'])/float(idle['duration_s'])
                active_energy+=e
                adjusted_energy+=e-idle_power*t
                duration+=t
                calls+=count
            result.append(dict(offset_ms=float(offset_ms),drift_ppm=float(drift_ppm),
                               calls=calls,gross_mean_mj=1000*active_energy/calls,
                               idle_adjusted_mean_mj=1000*adjusted_energy/calls,
                               mean_duration_ms=1000*duration/calls,
                               status='SENSITIVITY_ONLY'))
    return dict(operation_id=operation_id,primitive=rows[0]['primitive'],
                variant=rows[0]['variant'],method='Hypothetical offset/drift scenarios; not calibration',
                sample_rate_hz=rate,current_sha256=expected,
                sample_time_model='record_id/sample_rate_hz as in original capture runner',
                scenarios=result,unavailable_scenarios=skipped,
                limitation='No evidence that true offset or drift lies within the scenario grid. PROVISIONAL status remains.')


def target_operations(target):
    if (target/'power/capture.json').is_file():
        return [target]
    operations=sorted(path for path in target.glob('op-*') if path.is_dir())
    if not operations:
        raise ValueError('No saved operation directories found')
    if not (target/'batches.csv').is_file():
        raise ValueError('Run has no batches.csv; wait for the measurement to finish')
    incomplete=[path.name for path in operations if not
                (path/'power/capture.json').is_file() or not (path/'uart.log').is_file()]
    if incomplete:
        raise ValueError('Incomplete operations in run: '+', '.join(incomplete))
    with (target/'batches.csv').open(newline='') as source:
        count=sum(1 for _ in csv.DictReader(source))
    if count!=20*len(operations):
        raise ValueError('Combined batches.csv does not cover every saved operation')
    return operations


def scenario_rows(reports):
    return [dict(operation_id=report['operation_id'],primitive=report['primitive'],
                 variant=report['variant'],**scenario)
            for report in reports for scenario in report['scenarios']]


def overview_rows(reports):
    result=[]
    for report in reports:
        rows=report['scenarios']
        reference=next((row for row in rows if row['offset_ms']==0 and row['drift_ppm']==0),None)
        item=dict(operation_id=report['operation_id'],primitive=report['primitive'],
                  variant=report['variant'],scenarios=len(rows),
                  status='SENSITIVITY_ONLY')
        for metric in ('gross_mean_mj','idle_adjusted_mean_mj'):
            values=[row[metric] for row in rows]
            central=reference[metric] if reference else None
            item[metric+'_at_zero']=central
            item[metric+'_scenario_min']=min(values)
            item[metric+'_scenario_max']=max(values)
            item[metric+'_max_deviation_percent']=(
                max(abs(value-central) for value in values)/abs(central)*100
                if central else None)
        result.append(item)
    return result


def write_csv(path, rows):
    with path.open('w',newline='') as output:
        writer=csv.DictWriter(output,fieldnames=list(rows[0]))
        writer.writeheader();writer.writerows(rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target',type=Path,help='Saved run directory or one op-NN directory')
    parser.add_argument('--offset-ms',default='-1,-0.05,0,0.05,1',
                        help='Comma-separated hypothetical origin shifts in ms')
    parser.add_argument('--drift-ppm',default='0',
                        help='Comma-separated hypothetical clock drift values')
    parser.add_argument('--output-dir',type=Path,required=True)
    args=parser.parse_args()
    try:
        offsets=scenarios(args.offset_ms)
        drifts=scenarios(args.drift_ppm)
        reports=[analyze(path,offsets,drifts) for path in target_operations(args.target)]
    except (OSError,ValueError,KeyError,TypeError) as exc:
        parser.error(str(exc))
    payload=dict(target=str(args.target.resolve()),operations=reports,
                 limitation='Hypothetical grid, not calibrated offset/drift bounds; PROVISIONAL status remains')
    args.output_dir.mkdir(parents=True,exist_ok=False)
    (args.output_dir/'alignment_sensitivity.json').write_text(json.dumps(payload,indent=2)+'\n')
    write_csv(args.output_dir/'alignment_sensitivity.csv',scenario_rows(reports))
    write_csv(args.output_dir/'sensitivity_overview.csv',overview_rows(reports))
    print(f"Analyzed {len(reports)} completed operations; calibration status remains PROVISIONAL")


if __name__=='__main__':
    main()
